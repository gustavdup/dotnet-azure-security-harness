"""3.3.0 final fix C part 2: release order (R2-I2), verify before the tag push (R2-I3), the release
assets (R2-M5), diff headers (R2-M7), tag free through the API (R2-M8) and the attestation:
unavailable path offline (owner decision: no Enterprise plan)."""
import hashlib
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

from harnesslib import ghcr as G
from harnesslib import releasecheck as R

from test_fix330_C_releasecheck import (REF, REPO, V, Api, attest_ok, git, outcomes, release_commit, repo,  # noqa: F401
                                        run_verify)

ROOT = Path(__file__).resolve().parents[2]
WF = ROOT / ".github" / "workflows" / "release.yml"
SHA = "d" * 40
DIGEST = REF.rsplit("@", 1)[1]


def _doc():
    return yaml.safe_load(WF.read_text())


def _step(job, pred):
    return next(s for s in _doc()["jobs"][job]["steps"] if pred(s))


# ----------------------------------------------------------------------------- R2-M7: diff headers


def test_added_line_starting_with_plus_plus_is_counted(repo):
    """Plant: the release commit adds '++ x' next to the pin; git shows it as '+++ x', which the old
    reader took for a file header. pins must FAIL."""
    x = git(repo, "rev-parse", "main")

    def tamper(root):
        p = root / ".github" / "workflows" / "pr-gate.yml"
        p.write_text(p.read_text() + "++ x\n")
    release_commit(repo, "v3.3.0", extra=tamper)
    rows = run_verify(repo, "v3.3.0", Api(x))
    assert outcomes(rows)["pins"] == "FAIL", R.render(rows)


def test_removed_line_starting_with_minus_minus_is_counted(repo):
    x = git(repo, "rev-parse", "main")
    p = repo / ".github" / "workflows" / "pr-gate.yml"
    p.write_text(p.read_text() + "-- y\n")
    git(repo, "commit", "-q", "-am", "with a -- line")
    x = git(repo, "rev-parse", "main")

    def tamper(root):
        q = root / ".github" / "workflows" / "pr-gate.yml"
        q.write_text(q.read_text().replace("-- y\n", ""))
    release_commit(repo, "v3.3.0", extra=tamper)
    assert outcomes(run_verify(repo, "v3.3.0", Api(x)))["pins"] == "FAIL"


def test_numstat_and_diff_lines_of_a_clean_pin(repo):
    x = git(repo, "rev-parse", "main")
    t = release_commit(repo, "v3.3.0")
    g = R.Git(repo)
    assert g.numstat(x, t, ".github/workflows/pr-gate.yml") == ("1", "1")
    minus, plus = g.diff_lines(x, t, ".github/workflows/pr-gate.yml")
    assert len(minus) == 1 and len(plus) == 1 and REF in plus[0]


# ----------------------------------------------------------------------------- R2-M8 and the private repo


def _pf(repo, api, head=lambda image, tag: 404):
    x = git(repo, "rev-parse", "main")
    return R.preflight(R.Git(repo), api.get, head, REPO, x, V, "refs/heads/main")


def test_tag_free_through_the_api(repo):
    x = git(repo, "rev-parse", "main")
    assert outcomes(_pf(repo, Api(x)))["tag free"] == "PASS"
    assert outcomes(_pf(repo, Api(x, tags={f"v{V}"})))["tag free"] == "FAIL"
    assert R.tag_absent(lambda p: (403, None), REPO, V).outcome == "ERROR"
    assert R.tag_absent(lambda p: (0, None), REPO, V).outcome == "ERROR"
    assert not hasattr(R, "live_ls_remote")                       # no unauthenticated git ls-remote


def test_private_repo_with_attestation_required_stops_before_the_build(repo):
    x = git(repo, "rev-parse", "main")
    rows = _pf(repo, Api(x, private=True))
    row = next(r for r in rows if r.check == "config")
    assert row.outcome == "FAIL" and R.exit_code(rows) == 1
    assert "private" in row.detail and "attestation: unavailable" in row.detail and "Enterprise" in row.detail
    assert R.exit_code(_pf(repo, Api(x, private=False))) == 0
    # The repo cannot be read: not a pass.
    api = Api(x)
    unread = lambda p: (502, None) if p == f"/repos/{REPO}" else api.get(p)  # noqa: E731
    rows = R.preflight(R.Git(repo), unread, lambda i, t: 404, REPO, x, V, "refs/heads/main")
    assert outcomes(rows)["config"] == "ERROR" and R.exit_code(rows) == 1


def test_private_repo_with_attestation_unavailable_passes_preflight(repo):
    (repo / "harness" / "config" / "release.yml").write_text(
        'attestation: unavailable\nattestation_unavailable_reason: "private repo without GitHub Enterprise Cloud"\n')
    git(repo, "commit", "-q", "-am", "config")
    x = git(repo, "rev-parse", "main")
    rows = _pf(repo, Api(x, private=True))
    assert R.exit_code(rows) == 0, R.render(rows)
    assert "Not attested" in next(r for r in rows if r.check == "config").detail


def test_staging_tag_of_a_failed_build_does_not_stop_a_rerun(repo):
    """Only :X.Y.Z burns the version; an rc-<commit> left by a failed build is overwritten."""
    x = git(repo, "rev-parse", "main")
    seen = []

    def head(image, tag):
        seen.append(tag)
        return 200 if tag.startswith("rc-") else 404
    rows = _pf(repo, Api(x), head=head)
    assert R.exit_code(rows) == 0 and seen == [V]


# ----------------------------------------------------------------------------- R2-I2: tag-image


class Registry:
    def __init__(self, tags=None, manifest=b'{"schemaVersion":2}', put_digest=None):
        self.manifest = manifest
        self.digest = "sha256:" + hashlib.sha256(manifest).hexdigest()
        self.tags = dict(tags or {})
        self.put_digest = put_digest
        self.puts = []

    def head(self, tag):
        return (200, self.tags[tag]) if tag in self.tags else (404, "")

    def get(self, digest):
        return (200, self.manifest, "application/vnd.oci.image.manifest.v1+json") if digest == self.digest else (404, b"", "")

    def put(self, tag, body, media):
        self.puts.append((tag, body, media))
        d = self.put_digest or "sha256:" + hashlib.sha256(body).hexdigest()
        self.tags[tag] = d
        return 201, d


def test_tag_image_copies_the_checked_manifest_and_reads_it_back():
    reg = Registry()
    row = R.tag_image(reg, REPO, reg.digest, V)
    assert row.outcome == "PASS", row
    assert reg.puts == [(V, reg.manifest, "application/vnd.oci.image.manifest.v1+json")]
    assert reg.tags[V] == reg.digest


def test_tag_image_refuses_another_image_under_the_version():
    reg = Registry()
    reg.tags[V] = "sha256:" + "9" * 64
    assert R.tag_image(reg, REPO, reg.digest, V).outcome == "FAIL" and not reg.puts
    same = Registry()
    same.tags[V] = same.digest                                     # a re-run of the last step only
    assert R.tag_image(same, REPO, same.digest, V).outcome == "PASS" and not same.puts


def test_tag_image_waits_for_the_registry_to_show_the_new_tag():
    """3.4.3: ghcr.io answered 404 for :3.4.2 right after the push; the read-back asks again."""
    class Lagging(Registry):
        def __init__(self, misses):
            super().__init__()
            self.misses = misses
            self.heads = 0

        def head(self, tag):
            self.heads += 1
            if tag in self.tags and self.misses > 0:
                self.misses -= 1
                return 404, ""
            return super().head(tag)
    slept = []
    lag = Lagging(misses=2)
    row = R.tag_image(lag, REPO, lag.digest, V, sleep=slept.append)
    assert row.outcome == "PASS" and "visible after 6 s" in row.detail and slept == [2, 4]
    never = Lagging(misses=99)
    slept = []
    row = R.tag_image(never, REPO, never.digest, V, sleep=slept.append)
    assert row.outcome == "FAIL" and "asked again for" in row.detail and slept == list(R.READBACK_DELAYS)
    other = Registry(put_digest="sha256:" + "8" * 64)
    slept = []
    assert R.tag_image(other, REPO, other.digest, V, sleep=slept.append).outcome == "FAIL" and slept == []


def test_tag_image_fails_closed():
    reg = Registry()
    assert R.tag_image(reg, REPO, "sha256:" + "0" * 64, V).outcome == "ERROR"          # digest not in the registry
    bad = Registry(put_digest="sha256:" + "8" * 64)
    assert R.tag_image(bad, REPO, bad.digest, V).outcome == "FAIL"                       # registry stored something else

    class Lying(Registry):
        def get(self, digest):
            return 200, b"other bytes", "application/vnd.oci.image.manifest.v1+json"
    lie = Lying()
    assert R.tag_image(lie, REPO, lie.digest, V).outcome == "FAIL" and not lie.puts

    class Down(Registry):
        def head(self, tag):
            return 0, ""
    assert R.tag_image(Down(), REPO, Down().digest, V).outcome == "ERROR"
    assert R.tag_image(reg, REPO, reg.digest, "3.3").outcome == "FAIL"


def test_build_adds_the_version_tag_only_as_the_last_step():
    steps = _doc()["jobs"]["build"]["steps"]
    runs = [str(s.get("run", "")) for s in steps]
    idx = {k: i for i, s in enumerate(steps) for k in [s.get("id") or s.get("name") or s.get("uses")]}
    tag = idx["version_tag"]
    attest = [i for i, s in enumerate(steps) if str(s.get("uses", "")).startswith("actions/attest@")]
    check = next(i for i, r in enumerate(runs) if "gh attestation verify" in r)
    upload = next(i for i, s in enumerate(steps) if str(s.get("uses", "")).startswith("actions/upload-artifact@"))
    assert len(attest) == 2 and max(attest) < tag and check < tag and upload < tag
    assert "releasecheck tag-image" in runs[tag]
    # Every step after it only prints.
    for r in runs[tag + 1:]:
        assert all(ln.strip().startswith(("echo", "if [", "{", "}")) or not ln.strip() for ln in r.splitlines()), r
    # Nothing before it names the version tag on the registry.
    for i, r in enumerate(runs[:tag]):
        assert not re.search(r':\$VERSION"?(\s|$)', r) and "$image:$VERSION\"" not in r, (i, r)
    push = steps[idx["push"]]["run"]
    assert 'staging="$image:rc-$GITHUB_SHA"' in push and 'docker push -q "$staging"' in push
    assert 'echo "ref=$image:$VERSION@$digest"' in push                  # the reference the pins will carry


def test_check_step_pulls_the_staging_digest_with_a_login_fallback():
    run = _step("build", lambda s: "gh attestation verify" in str(s.get("run", "")))["run"]
    pull = run.index('docker pull -q "$STAGING"')
    login = run.index("docker login")
    assert pull < login < run.index('docker create "$STAGING"')
    block = run[run.index("(dc=$(mktemp -d)"):]
    assert "trap 'rm -rf \"$dc\"' EXIT" in block and 'export DOCKER_CONFIG="$dc"' in block
    assert 'gh attestation verify "oci://$STAGING"' in run


# ----------------------------------------------------------------------------- shell steps, offline

SHIMS = {
    "docker": r'''#!/bin/bash
echo "docker $*" >> "$SHIM_LOG"
case "$1" in
  pull) [ -n "$ANON_PULL_FAILS" ] && [ ! -f "${DOCKER_CONFIG:-/nonexistent}/logged" ] && exit 1; exit 0 ;;
  login) cat >/dev/null; touch "$DOCKER_CONFIG/logged"; exit 0 ;;
  create) echo cid123 ;;
  cp) mkdir -p "$3"; echo "$GITHUB_REPOSITORY" > "$3/SOURCE"; : > "$3/requirements.txt" ;;
esac
exit 0
''',
    "python3": r'''#!/bin/bash
echo "python3 $*" >> "$SHIM_LOG"
if [ "$1 $2" = "-m venv" ]; then
  mkdir -p "$3/bin"
  for t in pip python; do printf '#!/bin/bash\necho "%s $*" >> "$SHIM_LOG"\n' "$t" > "$3/bin/$t"; chmod +x "$3/bin/$t"; done
fi
exit 0
''',
    "gh": r'''#!/bin/bash
echo "gh $*" >> "$SHIM_LOG"
if [ "$1 $2" = "release create" ]; then
  for a in "$@"; do case "$a" in */notes.md) cp "$a" "$SHIM_NOTES" ;; esac; done
fi
echo '[{"verificationResult":{}}]'
''',
}


def _shims(tmp_path):
    b = tmp_path / "shims"
    b.mkdir()
    for name, text in SHIMS.items():
        (b / name).write_text(text)
        (b / name).chmod(0o755)
    return b


def _bash(run, tmp_path, env):
    shims = _shims(tmp_path)
    full = {"PATH": f"{shims}:/usr/bin:/bin", "HOME": str(tmp_path), "RUNNER_TEMP": str(tmp_path / "rt"),
            "GITHUB_REPOSITORY": REPO, "GITHUB_SHA": SHA, "GITHUB_ACTOR": "someone", "GH_TOKEN": "t",
            "SHIM_LOG": str(tmp_path / "log"), "SHIM_NOTES": str(tmp_path / "notes.md"),
            "GITHUB_STEP_SUMMARY": str(tmp_path / "summary.md"), **env}
    (tmp_path / "rt").mkdir(exist_ok=True)
    # The image tree check (SEC10-2) as a shim: the step runs it from the checkout's harness/bin.
    chk = tmp_path / "harness" / "bin" / "image-tree-check.sh"
    chk.parent.mkdir(parents=True, exist_ok=True)
    chk.write_text('echo "image-tree-check $*" >> "$SHIM_LOG"\n')
    (chk.parent / "req-check.sh").write_text('echo "req-check $*" >> "$SHIM_LOG"\n')
    r = subprocess.run(["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", run], capture_output=True,
                       text=True, env=full, cwd=tmp_path)
    log = (tmp_path / "log").read_text() if (tmp_path / "log").exists() else ""
    return r, log


STAGING = f"ghcr.io/owner/dotnet-azure-security-harness:rc-{SHA}@{DIGEST}"


@pytest.mark.parametrize("mode,verifies", [("required", 2), ("unavailable", 0)])
def test_check_step_runs_gh_attestation_verify_only_when_required(tmp_path, mode, verifies):
    run = _step("build", lambda s: "gh attestation verify" in str(s.get("run", "")))["run"]
    (tmp_path / "rt" / "release").mkdir(parents=True)
    r, log = _bash(run, tmp_path, {"STAGING": STAGING, "REF": REF, "ATTESTATION": mode})
    assert r.returncode == 0, r.stderr + log
    assert log.count("gh attestation verify") == verifies, log
    assert (tmp_path / "rt" / "release" / "ref.txt").read_text().strip() == REF


def test_check_step_logs_in_when_the_anonymous_pull_fails(tmp_path):
    run = _step("build", lambda s: "gh attestation verify" in str(s.get("run", "")))["run"]
    (tmp_path / "rt" / "release").mkdir(parents=True)
    r, log = _bash(run, tmp_path, {"STAGING": STAGING, "REF": REF, "ATTESTATION": "required", "ANON_PULL_FAILS": "1"})
    assert r.returncode == 0, r.stderr + log
    assert log.count(f"docker pull -q {STAGING}") == 2 and "docker login ghcr.io" in log


def test_attest_steps_and_sbom_in_unavailable_mode():
    steps = _doc()["jobs"]["build"]["steps"]
    for s in steps:
        if str(s.get("uses", "")).startswith("actions/attest@"):
            assert s["if"] == "steps.cfg.outputs.attestation == 'required'"
    sbom = next(s for s in steps if str(s.get("name", "")).startswith("SBOM"))
    assert "if" not in sbom                                        # the SBOM is built in both modes
    upload = next(s for s in steps if str(s.get("uses", "")).startswith("actions/upload-artifact@"))
    assert "sbom.cdx.json" in upload["with"]["path"] and "if" not in upload


@pytest.mark.parametrize("mode,reason", [("required", ""), ("unavailable", "private repo without GitHub Enterprise Cloud")])
def test_publish_attaches_ref_and_sbom_and_says_not_attested(tmp_path, mode, reason):
    run = _step("publish", lambda s: "gh release create" in str(s.get("run", "")))["run"]
    build = tmp_path / "rt" / "build" / "77"
    build.mkdir(parents=True)
    (build / "sbom.cdx.json").write_text('{"components":[1]}')
    # 3.4.0 round 4 S5: the release tools' python writes the CHANGELOG part of the notes (releasecheck notes)
    py = tmp_path / "rt" / "rvenv" / "bin" / "python"
    py.parent.mkdir(parents=True)
    py.write_text('#!/bin/bash\necho "rvenv python $*" >> "$SHIM_LOG"\necho "### Upgrading from (notes)"\n')
    py.chmod(0o755)
    r, log = _bash(run, tmp_path, {"VERSION": V, "REF": REF, "ATTESTATION": mode, "REASON": reason})
    assert r.returncode == 0, r.stderr + log
    create = next(ln for ln in log.splitlines() if ln.startswith("gh release create"))
    assert f"harness-{V}.sbom.cdx.json" in create and f"harness-{V}.ref.txt" in create and "--verify-tag" in create
    assert (tmp_path / "rt" / f"harness-{V}.ref.txt").read_text().strip() == REF
    assert f"-m harnesslib.releasecheck notes --version {V} --repo {REPO}" in log
    notes = (tmp_path / "notes.md").read_text()
    if mode == "unavailable":
        assert f"Not attested: {reason}" in notes
    else:
        assert "attested by .github/workflows/release.yml" in notes and "Not attested" not in notes
    assert R.ref_asset_name(V) == f"harness-{V}.ref.txt"


# ----------------------------------------------------------------------------- R2-M5: after 90 days


def _expired(api):
    api.download = lambda run_id, name: None
    return api


@pytest.mark.parametrize("mode", ["required", "unavailable"])
def test_verify_reads_the_release_asset_after_the_artifact_expired(repo, mode):
    if mode == "unavailable":
        (repo / "harness" / "config" / "release.yml").write_text(
            'attestation: unavailable\nattestation_unavailable_reason: "private repo without GitHub Enterprise Cloud"\n')
        git(repo, "commit", "-q", "-am", "config")
    x = git(repo, "rev-parse", "main")
    release_commit(repo, "v3.3.0")
    api = _expired(Api(x))
    asked = []

    def asset(tag, name):
        asked.append((tag, name))
        return REF + "\n"
    rows, _ = R.verify(R.Git(repo), api.get, api.download, attest_ok, REPO, "v3.3.0", "refs/heads/main", release_asset=asset)
    assert outcomes(rows)["built"] == "PASS" and "expired" in R.render(rows), R.render(rows)
    assert asked == [("v3.3.0", f"harness-{V}.ref.txt")]
    assert R.exit_code(rows) == 0
    other = REF.replace("b" * 64, "e" * 64)
    rows, _ = R.verify(R.Git(repo), api.get, api.download, attest_ok, REPO, "v3.3.0", "refs/heads/main",
                       release_asset=lambda t, n: other)
    assert outcomes(rows)["built"] == "FAIL"
    rows, _ = R.verify(R.Git(repo), api.get, api.download, attest_ok, REPO, "v3.3.0", "refs/heads/main",
                       release_asset=lambda t, n: None)
    assert outcomes(rows)["built"] == "FAIL"


def test_a_live_artifact_wins_over_the_release_asset(repo):
    x = git(repo, "rev-parse", "main")
    release_commit(repo, "v3.3.0")
    api = Api(x)
    rows, _ = R.verify(R.Git(repo), api.get, api.download, attest_ok, REPO, "v3.3.0", "refs/heads/main",
                       release_asset=lambda t, n: pytest.fail("asset read although the artifact exists"))
    assert outcomes(rows)["built"] == "PASS"


def test_cli_verify_uses_the_release_asset(repo, monkeypatch):
    x = git(repo, "rev-parse", "main")
    release_commit(repo, "v3.3.0")
    api = _expired(Api(x))
    monkeypatch.setattr(R, "live_gh_get", api.get)
    monkeypatch.setattr(R, "live_download", lambda repo_, keep=None: api.download)
    monkeypatch.setattr(R, "live_run", attest_ok)
    monkeypatch.setattr(R, "live_release_asset", lambda repo_: (lambda t, n: REF))
    assert R.main(["verify", "v3.3.0", "--repo", REPO, "--git", str(repo), "--main-ref", "refs/heads/main"]) == 0


# ----------------------------------------------------------------------------- R2-I3: printed step 3


def _printed_step3(tmp_path, ref=REF):
    run = _step("build", lambda s: s.get("name") == "Next step")["run"]
    summary = tmp_path / "s.md"
    r = subprocess.run(["bash", "-eo", "pipefail", "-c", run], capture_output=True, text=True, env={
        **os.environ, "REF": ref, "VERSION": V, "ATTESTATION": "required", "REASON": "", "GITHUB_SHA": "MAINSHA",
        "GITHUB_REPOSITORY": REPO, "GITHUB_STEP_SUMMARY": str(summary)})
    assert r.returncode == 0, r.stderr
    text = summary.read_text()
    return text.split("```sh\n", 1)[1].split("```", 1)[0]


def test_printed_step3_verifies_before_the_push(tmp_path):
    block = _printed_step3(tmp_path)
    assert "commit -am" not in block and "git add .github/workflows" in block
    order = ["git status --porcelain", "pin-image.sh", "git add .github/workflows", "git tag -a", "releasecheck verify",
             "git push origin v"]
    pos = [block.index(k) for k in order]
    assert pos == sorted(pos), block
    first, _, rest = block.partition("git push origin v")
    assert first.rstrip().endswith("&&"), "the push must be chained after verify"


def _owner_clone(tmp_path):
    """A harness-like origin (main with the five marked workflows) and the owner's clone."""
    src = tmp_path / "src"
    shutil.copytree(ROOT / ".github" / "workflows", src / ".github" / "workflows")
    shutil.copytree(ROOT / "harness" / "bin", src / "harness" / "bin")
    (src / "harness" / "x.py").write_text("x = 1\n")
    git(tmp_path, "init", "-q", "-b", "main", str(src))
    for k, v in (("user.email", "t@example.invalid"), ("user.name", "t")):
        git(src, "config", k, v)
    git(src, "add", "-A")
    git(src, "commit", "-q", "-m", "X")
    sha = git(src, "rev-parse", "HEAD")
    git(tmp_path, "clone", "-q", "--bare", str(src), str(tmp_path / "origin.git"))
    git(tmp_path, "clone", "-q", str(tmp_path / "origin.git"), str(tmp_path / "owner"))
    owner = tmp_path / "owner"
    for k, v in (("user.email", "t@example.invalid"), ("user.name", "t")):
        git(owner, "config", k, v)
    return owner, sha


def _run_step3(tmp_path, verify_rc, dirty=False):
    owner, sha = _owner_clone(tmp_path)
    block = _printed_step3(tmp_path).replace("MAINSHA", sha)
    if dirty:
        (owner / "harness" / "x.py").write_text("x = 2  # a stray local edit\n")
    shim = tmp_path / "shim"
    shim.mkdir()
    (shim / "python3").write_text(f"#!/bin/bash\necho \"python3 $*\" >> {tmp_path}/verify.log\nexit {verify_rc}\n")
    (shim / "gh").write_text("#!/bin/bash\necho token\n")
    for f in shim.iterdir():
        f.chmod(0o755)
    r = subprocess.run(["bash", "-c", block], cwd=owner, capture_output=True, text=True,
                       env={**os.environ, "PATH": f"{shim}:{os.environ['PATH']}"})
    pushed = git(tmp_path / "origin.git", "tag", "--list", "v*")
    ran = (tmp_path / "verify.log").read_text() if (tmp_path / "verify.log").exists() else ""
    return r, pushed, ran


def test_step3_pushes_the_tag_when_verify_is_ok(tmp_path):
    r, pushed, ran = _run_step3(tmp_path, 0)
    assert pushed == f"v{V}", r.stderr
    assert f"releasecheck verify v{V} --repo {REPO}" in ran


def test_step3_does_not_push_when_verify_is_not_ok(tmp_path):
    """Plant: verify says NOT OK (a wrong digest pasted, an extra change); the tag stays local."""
    r, pushed, ran = _run_step3(tmp_path, 1)
    assert pushed == "" and "releasecheck verify" in ran, r.stderr


def test_step3_stops_on_local_changes_before_committing(tmp_path):
    """Plant: a stray edit in the owner's clone would have gone into the release commit (commit -am)."""
    r, pushed, ran = _run_step3(tmp_path, 0, dirty=True)
    assert pushed == "" and ran == "", r.stderr
    assert git(tmp_path / "owner", "log", "-1", "--format=%s") == "X"     # nothing committed


# ----------------------------------------------------------------------------- ghcr cleanup and rc-*


def test_cleanup_lists_old_staging_tags_but_never_a_released_version():
    from datetime import datetime, timezone
    old = "2026-01-01T00:00:00Z"
    now = datetime(2026, 12, 16, tzinfo=timezone.utc)

    def v(i, tags, digest):
        return {"id": i, "name": digest, "created_at": old, "metadata": {"container": {"tags": tags}}}
    d1, d2, d3 = ("sha256:" + c * 64 for c in "123")
    versions = [v(1, ["rc-" + "a" * 40], d1),                  # a build that stopped before its last step
                v(2, ["rc-" + "b" * 40, "3.3.0"], d2),         # released: the version carries 3.3.0
                v(3, ["rc-" + "c" * 40], d3)]                  # pinned by a v* tag
    picks = G.deletable(versions, {d3}, now, 30)
    assert [p["id"] for p in picks] == [1]
    assert not G.deletable([v(4, ["rc-short"], d1)], set(), now, 30)
