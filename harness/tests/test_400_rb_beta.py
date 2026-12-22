"""4.0.0 RB: beta releases. Version parsing and order, release preflight and verify per branch and
channel, the GitHub pre-release, the product repo's harness_channel (updates.yml), the pin check
per channel (WF-02 and HX-VERSIONS), the Dependabot template, the nightly behind logic and the
channel command. All offline (fake GitHub API, a fixture git repo)."""
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path

import pytest
import yaml

from harnesslib import channel as C
from harnesslib import releasecheck as R
from harnesslib import updates as U
from harnesslib import versions as V

ROOT = Path(__file__).resolve().parents[2]
PIN = ROOT / "harness" / "bin" / "pin-image.sh"
REPO = "Owner/dotnet-azure-security-harness"
SRC = "acme/harness"
DIGEST = "sha256:" + "b" * 64
HEAD = "c" * 40
SHA_FINAL, SHA_B1, SHA_B2, SHA_OLD = "1" * 40, "2" * 40, "3" * 40, "4" * 40


def check(name, conclusion="success"):
    return {"name": name, "app": {"id": 15368}, "status": "completed", "conclusion": conclusion,
            "completed_at": "2026-12-20T10:00:00Z"}


# --------------------------------------------------------------------------- versions


def test_version_parsing_and_order():
    p = V.parse_harness_version
    order = ["3.4.0", "4.0.0-beta.1", "4.0.0-beta.2", "4.0.0-beta.10", "4.0.0", "4.0.1-beta.1", "4.0.1", "4.1.0-beta.1"]
    assert sorted(order, key=p) == order
    assert p("v4.0.0-beta.2") == p("4.0.0-beta.2") and str(p("v4.0.0-beta.2")) == "4.0.0-beta.2"
    assert p("4.0.0-beta.1") < p("4.0.0-beta.2") < p("4.0.0")
    for bad in ("4.0.0-beta", "4.0.0-beta.0", "4.0.0-rc.1", "4.0.0-beta.01", "04.0.0", "4.0", "4.0.0.1", "4.0.0-BETA.1", ""):
        assert p(bad) is None, bad
    assert V.is_beta("4.0.0-beta.3") and not V.is_beta("4.0.0") and not V.is_beta("junk")


def test_channel_allows_and_pin_problem():
    assert V.channel_allows("stable", "4.0.0") and not V.channel_allows("stable", "4.0.0-beta.1")
    assert V.channel_allows("beta", "4.0.0") and V.channel_allows("beta", "4.0.0-beta.1")
    assert V.pin_channel_problem("4.0.0-beta.1", "beta") == ""
    assert "harness_channel is stable" in V.pin_channel_problem("4.0.0-beta.1", "stable")
    assert V.pin_channel_problem("4.0.0", "stable") == "" and V.pin_channel_problem("4.0.0", "beta") == ""
    assert "not a harness release" in V.pin_channel_problem("4.0.0-rc.1", "beta")


RELEASES = [("v3.4.0", False), ("v4.0.0-beta.1", True), ("v4.0.0-beta.2", True)]


def test_nightly_stable_repo_is_not_behind_because_a_beta_exists():
    assert V.harness_release_state("3.4.0", RELEASES, "stable") == ("PASS", "3.4.0", "")
    # A beta tag that is not a GitHub pre-release (or a final marked pre-release) is not a release here.
    assert V.harness_release_state("3.4.0", [("v3.4.0", False), ("v4.0.0-beta.3", False), ("v4.0.0", True)], "stable")[0] == "PASS"


def test_nightly_beta_repo_behind_on_a_newer_beta_and_warned_after_the_final():
    assert V.harness_release_state("4.0.0-beta.1", RELEASES, "beta")[:2] == ("BEHIND", "4.0.0-beta.2")
    assert V.harness_release_state("4.0.0-beta.2", RELEASES, "beta")[0] == "PASS"
    st, latest, note = V.harness_release_state("4.0.0-beta.2", RELEASES + [("v4.0.0", False)], "beta")
    assert st == "WARN" and latest == "4.0.0" and "final release v4.0.0 has shipped" in note
    # A beta repo on the final is behind the next beta, never warned.
    assert V.harness_release_state("4.0.0", RELEASES + [("v4.0.0", False), ("v4.1.0-beta.1", True)], "beta")[0] == "BEHIND"
    assert V.harness_release_state("4.0.0", RELEASES + [("v4.0.0", False), ("v4.1.0-beta.1", True)], "stable")[0] == "PASS"
    assert V.harness_release_state("4.0.0-rc", RELEASES, "beta")[0] == "ERROR"


def _gh_releases(rels):
    body = [{"tag_name": t, "prerelease": pre, "draft": False, "published_at": "2026-12-01T00:00:00Z"} for t, pre in rels]
    body.append({"tag_name": "v9.9.9", "prerelease": False, "draft": True})   # a draft is never a release
    return body


def _component_row(pinned, channel, rels):
    comp = V.Component(id=SRC, name="harness", type="harness", updated_by="github-actions", pinned_in="workflows",
                       latest_from={"github_release": SRC})
    pin = V.Pin(SRC, "harness", pinned, version=pinned, package=SRC)
    lk = V.Lookups(lambda path: (200, _gh_releases(rels)) if path.startswith(f"/repos/{SRC}/releases") else (404, None), None)
    return V._component_row(comp, pin, lk, datetime(2026, 12, 22, tzinfo=timezone.utc), {"harness_channel": channel}, [])


def test_component_row_per_channel():
    assert _component_row("v3.4.0", "stable", RELEASES)["state"] == "PASS"
    row = _component_row("v4.0.0-beta.1", "beta", RELEASES)
    assert row["state"] == "BEHIND" and row["latest"] == "4.0.0-beta.2" and row["days_behind"] == 21
    row = _component_row("v4.0.0-beta.2", "beta", RELEASES + [("v4.0.0", False)])
    assert row["state"] == "WARN" and "has shipped" in row["note"]
    assert _component_row("v4.0.0-rc.1", "beta", RELEASES)["state"] == "ERROR"


def _product(tmp_path, comment, sha, channel=None):
    wf = tmp_path / ".github" / "workflows"
    wf.mkdir(parents=True, exist_ok=True)
    (wf / "pr-gate.yml").write_text(
        "on: pull_request\njobs:\n  harness:\n"
        f"    uses: {SRC}/.github/workflows/pr-gate.yml@{sha} # {comment}\n")
    (tmp_path / ".harness").mkdir(exist_ok=True)
    text = (ROOT / "harness" / "templates" / "settings" / "updates.yml").read_text()
    if channel:
        text = text.replace("harness_channel: stable", f"harness_channel: {channel}")
    (tmp_path / ".harness" / "updates.yml").write_text(text)
    shutil.copy(ROOT / "harness" / "templates" / "dependabot" / "dependabot.yml", tmp_path / ".github" / "dependabot.yml")
    return tmp_path


def _tags(path):
    tags = {"v3.4.0": SHA_OLD, "v4.0.0-beta.1": SHA_B1, "v4.0.0-beta.2": SHA_B2, "v4.0.0": SHA_FINAL}
    name = path.rsplit("/", 1)[1]
    if f"/repos/{SRC}/git/ref/tags/" in path and name in tags:
        return 200, {"object": {"type": "commit", "sha": tags[name]}}
    return 404, None


def test_caller_pin_rows_accept_a_beta_only_on_the_beta_channel(tmp_path):
    repo = _product(tmp_path, "v4.0.0-beta.1", SHA_B1)
    lk = V.Lookups(_tags, None)
    assert V.caller_pin_rows(lk, repo, SRC, "beta") == []
    rows = V.caller_pin_rows(lk, repo, SRC, "stable")
    assert len(rows) == 1 and rows[0]["state"] == "FAIL" and "harness_channel is stable" in rows[0]["note"]
    assert V.caller_pin_rows(lk, repo, SRC) == rows                                   # default: stable
    bad = V.caller_pin_rows(lk, _product(tmp_path, "v4.0.0-beta.1", SHA_B2), SRC, "beta")
    assert bad and bad[0]["state"] == "FAIL" and "not the v4.0.0-beta.1 release commit" in bad[0]["note"]


# --------------------------------------------------------------------------- updates.yml, WF-02, Dependabot


def test_updates_channel_key(tmp_path):
    p = tmp_path / "updates.yml"
    p.write_text("version: 1\n")
    assert U.load_updates(p).harness_channel == "stable"                              # default
    p.write_text("version: 1\nharness_channel: beta\n")
    assert U.load_updates(p).harness_channel == "beta"
    p.write_text("version: 1\nharness_channel: nightly\n")
    with pytest.raises(U.PolicyError, match="stable or beta"):
        U.load_updates(p)
    assert U.load_updates(ROOT / "harness" / "templates" / "settings" / "updates.yml").harness_channel == "stable"


def test_wf02_refuses_a_beta_pin_on_the_stable_channel(tmp_path):
    repo = _product(tmp_path, "v4.0.0-beta.1", SHA_B1)
    sync = U.sync_problems(repo / ".harness" / "updates.yml", repo / ".github" / "dependabot.yml", source=SRC)
    assert any("harness_channel is stable" in s for s in sync), sync
    repo = _product(tmp_path, "v4.0.0-beta.1", SHA_B1, channel="beta")
    assert U.sync_problems(repo / ".harness" / "updates.yml", repo / ".github" / "dependabot.yml", source=SRC) == []
    repo = _product(tmp_path, "v4.0.0", SHA_FINAL)
    assert U.sync_problems(repo / ".harness" / "updates.yml", repo / ".github" / "dependabot.yml", source=SRC) == []
    # Another owner's reusable workflow at a beta is not the harness pin.
    (repo / ".github" / "workflows" / "other.yml").write_text(
        f"on: push\njobs:\n  x:\n    uses: other/thing/.github/workflows/x.yml@{'5' * 40} # v1.0.0-beta.1\n")
    assert U.sync_problems(repo / ".harness" / "updates.yml", repo / ".github" / "dependabot.yml", source=SRC) == []


@pytest.mark.parametrize("channel", ["stable", "beta"])
def test_dependabot_template_per_channel(tmp_path, channel):
    """One template serves both channels: no ignore rule on the github-actions entry (it would hold
    back the final release on the beta channel; a stable pin is never offered a pre-release), and
    WF-02 finds nothing with either channel and a matching pin."""
    tpl = yaml.safe_load((ROOT / "harness" / "templates" / "dependabot" / "dependabot.yml").read_text())
    gha = [u for u in tpl["updates"] if u["package-ecosystem"] == "github-actions"]
    assert len(gha) == 1 and "ignore" not in gha[0]
    pin = ("v4.0.0-beta.1", SHA_B1) if channel == "beta" else ("v4.0.0", SHA_FINAL)
    repo = _product(tmp_path, *pin, channel=channel)
    assert U.sync_problems(repo / ".harness" / "updates.yml", repo / ".github" / "dependabot.yml", source=SRC) == []


# --------------------------------------------------------------------------- releasecheck


def test_gate_branch_globs():
    m = R.gate_branch_match
    assert m("main", "") and not m("feature/v4", "")                                  # unset: main only
    assert m("feature/v4", "main, feature/**") and m("feature/a/b", "feature/**")
    assert m("feature/v4", "feature/*") and not m("feature/a/b", "feature/*")
    assert not m("feature/v4", "!feature/v4") and m("rel-1", "rel-?") and not m("rel-10", "rel-?")


def test_check_branch_rules():
    assert R.check_branch("4.0.0", "main", "").outcome == "PASS"
    assert R.check_branch("4.0.0-beta.1", "main", "").outcome == "PASS"
    assert R.check_branch("4.0.0-beta.1", "feature/v4", "feature/**").outcome == "PASS"
    stable = R.check_branch("4.0.0", "feature/v4", "feature/**")
    assert stable.outcome == "FAIL" and "main only" in stable.detail
    assert R.check_branch("4.0.0-beta.1", "feature/v4", "").outcome == "FAIL"           # not a gate branch
    assert R.check_branch("4.0.0-beta.1", "topic/x", "feature/**").outcome == "FAIL"
    assert R.check_branch("4.0.0-beta.1", "a..b", "**").outcome == "FAIL"
    assert R.verdicts_for("4.0.0", "main") == ("Final verdict",)
    assert R.verdicts_for("4.0.0-beta.1", "feature/v4") == ("Final verdict", "Branch verdict")


def git(root, *args):
    return subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True, check=True).stdout.strip()


def _harness_repo(tmp_path, version, branch="main"):
    root = tmp_path / "h"
    (root / "harness" / "config").mkdir(parents=True)
    shutil.copytree(ROOT / ".github" / "workflows", root / ".github" / "workflows")
    (root / "harness" / "VERSION").write_text(version + "\n")
    (root / "harness" / "CHANGELOG.md").write_text(f"# Changelog\n\n## {version} (2026-12-22)\n\n- things\n")
    shutil.copy(ROOT / "harness" / "config" / "release.yml", root / "harness" / "config" / "release.yml")
    git(tmp_path, "init", "-q", "-b", "main", str(root))
    git(root, "config", "user.email", "t@example.invalid")
    git(root, "config", "user.name", "t")
    git(root, "add", "-A")
    git(root, "commit", "-q", "-m", "base")
    if branch != "main":
        git(root, "switch", "-q", "-c", branch)
        (root / "harness" / "x.txt").write_text("feature\n")
        git(root, "add", "-A")
        git(root, "commit", "-q", "-m", "feature work")
        git(root, "switch", "-q", "main")
    git(root, "update-ref", f"refs/remotes/origin/{branch}", branch)
    if branch != "main":
        git(root, "update-ref", "refs/remotes/origin/main", "main")
    return root, git(root, "rev-parse", branch)


class Api:
    def __init__(self, x, version, base="main", verdicts=(), run_branch="main", pulls=None):
        self.x, self.version, self.run_branch = x, version, run_branch
        self.verdicts = list(verdicts)
        self.ref = f"ghcr.io/{REPO.lower()}:{version}@{DIGEST}"
        self.pulls = pulls if pulls is not None else [
            {"number": 7, "merged_at": "2026-12-20T10:05:00Z", "merge_commit_sha": x, "base": {"ref": base}, "head": {"sha": HEAD}}]

    def get(self, path):
        if path == f"/repos/{REPO}":
            return 200, {"private": False}
        if path.startswith(f"/repos/{REPO}/git/ref/tags/"):
            return 404, None
        if path.startswith(f"/repos/{REPO}/commits/{self.x}/pulls"):
            return 200, self.pulls
        if path.startswith(f"/repos/{REPO}/commits/{HEAD}/check-runs"):
            name = path.split("check_name=")[1].split("&")[0].replace("%20", " ")
            return 200, {"check_runs": [c for c in self.verdicts if c["name"] == name]}
        if path.startswith(f"/repos/{REPO}/actions/workflows/release.yml/runs"):
            return 200, {"workflow_runs": [{"id": 77, "head_sha": self.x, "head_branch": self.run_branch,
                                            "path": ".github/workflows/release.yml", "event": "workflow_dispatch",
                                            "conclusion": "success"}]}
        return 404, None

    def download(self, run_id, name):
        return self.ref if (run_id, name) == (77, f"release-image-{self.version}") else None


def outcomes(rows):
    return {r.check: r.outcome for r in rows}


def _preflight(root, x, api, version, branch, gates=""):
    ref = "refs/remotes/origin/main" if branch == "main" else f"refs/remotes/origin/{branch}"
    return R.preflight(R.Git(root), api.get, lambda image, tag: 404, REPO, x, version, ref, branch, gates)


def test_preflight_beta_from_a_gate_branch_with_the_full_gate(tmp_path):
    v = "4.0.0-beta.1"
    root, x = _harness_repo(tmp_path, v, "feature/v4")
    ok = _preflight(root, x, Api(x, v, "feature/v4", [check("Branch verdict")]), v, "feature/v4", "main, feature/**")
    assert R.exit_code(ok) == 0, R.render(ok)
    assert outcomes(ok)["on branch"] == "PASS" and "Branch verdict" in next(r.detail for r in ok if r.check == "reviewed")
    # Without the full gate passing on the merged head: refused.
    for verdicts in ([], [check("Branch verdict", "failure")], [check("Draft verdict")]):
        rows = _preflight(root, x, Api(x, v, "feature/v4", verdicts), v, "feature/v4", "main, feature/**")
        assert outcomes(rows)["reviewed"] == "FAIL" and R.exit_code(rows) == 1, R.render(rows)
    # Not merged through a pull request into that branch: refused.
    rows = _preflight(root, x, Api(x, v, "other", [check("Branch verdict")]), v, "feature/v4", "feature/**")
    assert outcomes(rows)["reviewed"] == "FAIL"
    # The branch is not in HARNESS_GATE_BRANCHES: refused before anything else.
    rows = _preflight(root, x, Api(x, v, "feature/v4", [check("Branch verdict")]), v, "feature/v4", "main")
    assert outcomes(rows)["branch"] == "FAIL" and R.exit_code(rows) == 1


def test_preflight_stable_stays_main_only_with_final_verdict(tmp_path):
    root, x = _harness_repo(tmp_path, "4.0.0", "feature/v4")
    rows = _preflight(root, x, Api(x, "4.0.0", "feature/v4", [check("Branch verdict")]), "4.0.0", "feature/v4", "feature/**")
    assert outcomes(rows)["branch"] == "FAIL" and R.exit_code(rows) == 1
    root2, x2 = _harness_repo(tmp_path / "m", "4.0.0")
    good = _preflight(root2, x2, Api(x2, "4.0.0", "main", [check("Final verdict")]), "4.0.0", "main")
    assert R.exit_code(good) == 0, R.render(good)
    # "Branch verdict" never stands in for "Final verdict" on main.
    rows = _preflight(root2, x2, Api(x2, "4.0.0", "main", [check("Branch verdict")]), "4.0.0", "main")
    assert outcomes(rows)["reviewed"] == "FAIL"


def test_preflight_refuses_a_prerelease_label_that_is_not_beta(tmp_path):
    root, x = _harness_repo(tmp_path, "4.0.0-rc.1")
    rows = _preflight(root, x, Api(x, "4.0.0-rc.1", "main", [check("Final verdict")]), "4.0.0-rc.1", "main")
    assert outcomes(rows)["version"] == "FAIL" and R.exit_code(rows) == 1


def _release_commit(root, branch, version):
    git(root, "switch", "-q", "--detach", branch)
    r = subprocess.run(["bash", str(PIN), f"ghcr.io/{REPO.lower()}:{version}@{DIGEST}"], cwd=root, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    git(root, "commit", "-q", "-am", f"Release v{version}")
    git(root, "tag", f"v{version}")
    git(root, "switch", "-q", "main")


def _verify(root, api, tag, attest, branch=None):
    return R.verify(R.Git(root), api.get, api.download, attest, REPO, tag, "refs/remotes/origin/main", branch=branch)


def test_verify_beta_from_a_gate_branch(tmp_path):
    v = "4.0.0-beta.1"
    root, x = _harness_repo(tmp_path, v, "feature/v4")
    _release_commit(root, "feature/v4", v)
    seen = []

    def attest(cmd):
        seen.append(cmd[cmd.index("--source-ref") + 1])
        return 0, '[{"verificationResult": {}}]'
    api = Api(x, v, "feature/v4", [check("Branch verdict")], run_branch="feature/v4")
    rows, ref = _verify(root, api, f"v{v}", attest)
    assert R.exit_code(rows) == 0, R.render(rows)
    assert ref.endswith(f":{v}@{DIGEST}") and set(seen) == {"refs/heads/feature/v4"}
    # The gate branch was merged and deleted: GitHub's record of the merge into it is the proof.
    git(root, "update-ref", "-d", "refs/remotes/origin/feature/v4")
    rows, _ = _verify(root, api, f"v{v}", attest)
    assert R.exit_code(rows) == 0 and outcomes(rows)["on branch"] == "PASS", R.render(rows)
    # Built on another branch than the one the commit was reviewed into: refused.
    rows, _ = _verify(root, Api(x, v, "feature/v4", [check("Branch verdict")], run_branch="topic"), f"v{v}", attest)
    assert R.exit_code(rows) == 1


def test_verify_stable_tag_off_main_fails(tmp_path):
    root, x = _harness_repo(tmp_path, "4.0.0", "feature/v4")
    _release_commit(root, "feature/v4", "4.0.0")
    api = Api(x, "4.0.0", "feature/v4", [check("Branch verdict")], run_branch="feature/v4")
    rows, _ = _verify(root, api, "v4.0.0", lambda c: (0, "[{}]"))
    assert R.exit_code(rows) == 1 and outcomes(rows).get("on main") == "FAIL", R.render(rows)
    rows, _ = _verify(root, api, "v4.0.0", lambda c: (0, "[{}]"), branch="feature/v4")
    assert outcomes(rows)["branch"] == "FAIL"


def test_tag_image_accepts_a_beta_version():
    class Reg:
        digest = DIGEST

        def __init__(self):
            self.tags = {}

        def head(self, tag):
            return (200, self.tags[tag]) if tag in self.tags else (404, "")

        def get(self, digest):
            return 500, b"", ""
    row = R.tag_image(Reg(), REPO, DIGEST, "4.0.0-beta.1")
    assert row.outcome == "ERROR" and "manifest" in row.detail      # past the version check, stopped at the fake registry
    assert R.tag_image(Reg(), REPO, DIGEST, "4.0.0-beta").outcome == "FAIL"


# --------------------------------------------------------------------------- release.yml


def _wf():
    return yaml.safe_load((ROOT / ".github" / "workflows" / "release.yml").read_text())


def test_release_workflow_beta_rules():
    wf = _wf()
    text = (ROOT / ".github" / "workflows" / "release.yml").read_text()
    for job in ("build", "publish"):
        cond = wf["jobs"][job]["if"]
        assert "github.ref == 'refs/heads/main'" in cond and "contains(inputs.version, '-beta.')" in cond
        assert "startsWith(github.ref, 'refs/heads/')" in cond
    pre = next(s for s in wf["jobs"]["build"]["steps"] if s.get("id") == "cfg")
    assert pre["env"]["GATE_BRANCHES"] == "${{ vars.HARNESS_GATE_BRANCHES }}"
    assert '--branch "$GITHUB_REF_NAME"' in pre["run"] and '--gate-branches "$GATE_BRANCHES"' in pre["run"]
    assert "refs/heads/main" not in next(s["run"] for s in wf["jobs"]["build"]["steps"] if "gh attestation verify" in str(s.get("run")))
    publish = next(s["run"] for s in wf["jobs"]["publish"]["steps"] if "gh release create" in str(s.get("run")))
    assert "--prerelease --latest=false" in publish and '"${channel[@]}"' in publish
    assert text.count("(-beta\\.[1-9][0-9]*)?$") == 2                   # both version checks accept a beta
    # The image is never given a moving tag (latest, beta, stable).
    for moving in (":latest", ":beta", ":stable"):
        assert moving not in text


# --------------------------------------------------------------------------- channel command


def _release_api(rels):
    def get(path):
        if path.startswith(f"/repos/{SRC}/releases"):
            return 200, _gh_releases(rels)
        return _tags(path)
    return V.Lookups(get, None)


def test_channel_choose():
    rels = [("v3.4.0", False), ("v4.0.0-beta.1", True), ("v4.0.0-beta.2", True)]
    assert C.choose("beta", ["3.4.0"], rels) == ("4.0.0-beta.2", "pin v4.0.0-beta.2 (from v3.4.0)")
    assert C.choose("stable", ["3.4.0"], rels)[0] is None                          # nothing newer on stable
    target, why = C.choose("stable", ["4.0.0-beta.2"], rels)
    assert target is None and why.startswith("refused") and "never moved back" in why
    assert C.choose("stable", ["4.0.0-beta.2"], rels + [("v4.0.0", False)])[0] == "4.0.0"
    assert C.choose("beta", ["4.0.0-beta.2"], rels + [("v4.0.0", False)])[0] == "4.0.0"
    assert C.choose("beta", [], rels)[1].startswith("refused")


def test_channel_set_beta_pins_once_and_writes_the_channel(tmp_path):
    repo = _product(tmp_path, "v3.4.0", SHA_OLD)
    lk = _release_api([("v3.4.0", False), ("v4.0.0-beta.1", True), ("v4.0.0-beta.2", True)])
    out = []
    assert C.run_set(repo, repo / ".harness" / "updates.yml", SRC, "beta", lk, dry_run=True, out=out.append) == 0
    assert "v3.4.0" in (repo / ".github" / "workflows" / "pr-gate.yml").read_text()       # dry run changes nothing
    assert C.run_set(repo, repo / ".harness" / "updates.yml", SRC, "beta", lk, dry_run=False, out=out.append) == 0
    wf = (repo / ".github" / "workflows" / "pr-gate.yml").read_text()
    assert f"@{SHA_B2} # v4.0.0-beta.2" in wf
    assert U.load_updates(repo / ".harness" / "updates.yml").harness_channel == "beta"
    assert U.sync_problems(repo / ".harness" / "updates.yml", repo / ".github" / "dependabot.yml", source=SRC) == []
    assert V.caller_pin_rows(lk, repo, SRC, "beta") == []
    # Leaving beta before the final ships: refused, nothing changed.
    out.clear()
    assert C.run_set(repo, repo / ".harness" / "updates.yml", SRC, "stable", lk, dry_run=False, out=out.append) == 1
    assert U.load_updates(repo / ".harness" / "updates.yml").harness_channel == "beta"
    # After the final: stable pins it.
    lk2 = _release_api([("v3.4.0", False), ("v4.0.0-beta.2", True), ("v4.0.0", False)])
    assert C.run_set(repo, repo / ".harness" / "updates.yml", SRC, "stable", lk2, dry_run=False, out=out.append) == 0
    assert f"@{SHA_FINAL} # v4.0.0" in (repo / ".github" / "workflows" / "pr-gate.yml").read_text()
    assert U.load_updates(repo / ".harness" / "updates.yml").harness_channel == "stable"


def test_channel_set_inserts_the_key_when_missing(tmp_path):
    repo = _product(tmp_path, "v3.4.0", SHA_OLD)
    p = repo / ".harness" / "updates.yml"
    p.write_text(p.read_text().replace("harness_channel: stable\n", ""))
    assert "harness_channel" not in yaml.safe_load(p.read_text())
    lk = _release_api([("v3.4.0", False), ("v4.0.0-beta.1", True)])
    assert C.run_set(repo, p, SRC, "beta", lk, dry_run=False, out=lambda s: None) == 0
    assert yaml.safe_load(p.read_text())["harness_channel"] == "beta"


def test_channel_set_errors(tmp_path):
    repo = _product(tmp_path, "v3.4.0", SHA_OLD)
    p = repo / ".harness" / "updates.yml"
    assert C.run_set(repo, p, SRC, "beta", V.Lookups(lambda path: (500, None), None), False, out=lambda s: None) == 2
    assert C.run_set(repo, p, "not a repo", "beta", _release_api([("v3.4.0", False)]), False, out=lambda s: None) == 3
    p.write_text("version: 1\nharness_channel: nope\n")
    assert C.run_set(repo, p, SRC, "beta", _release_api([("v3.4.0", False)]), False, out=lambda s: None) == 3


def _beta_attest(seen):
    def attest(cmd):
        seen.append(cmd[cmd.index("--source-ref") + 1])
        return 0, '[{"verificationResult": {}}]'
    return attest


def test_verify_beta_after_the_gate_branch_merged_into_main_with_a_merge_commit(tmp_path):
    v = "4.0.0-beta.1"
    root, x = _harness_repo(tmp_path, v, "feature/v4")
    _release_commit(root, "feature/v4", v)
    git(root, "merge", "-q", "--no-ff", "-m", "merge feature/v4", "feature/v4")
    git(root, "update-ref", "refs/remotes/origin/main", "main")
    assert git(root, "merge-base", "--is-ancestor", x, "main") == ""             # X is on main now
    seen = []
    api = Api(x, v, "feature/v4", [check("Branch verdict")], run_branch="feature/v4")
    rows, _ = _verify(root, api, f"v{v}", _beta_attest(seen))
    assert R.exit_code(rows) == 0, R.render(rows)
    assert set(seen) == {"refs/heads/feature/v4"} and "into feature/v4" in next(r.detail for r in rows if r.check == "reviewed")


def test_verify_beta_after_the_gate_branch_was_rebased(tmp_path):
    v = "4.0.0-beta.1"
    root, x = _harness_repo(tmp_path, v, "feature/v4")
    _release_commit(root, "feature/v4", v)
    # Rewrite the gate branch: X is no longer on it.
    git(root, "update-ref", "refs/remotes/origin/feature/v4", "main")
    api = Api(x, v, "feature/v4", [check("Branch verdict")], run_branch="feature/v4")
    rows, _ = _verify(root, api, f"v{v}", _beta_attest([]))
    assert R.exit_code(rows) == 0 and "no longer holds" in next(r.detail for r in rows if r.check == "on branch"), R.render(rows)
    # Without GitHub's record of the reviewed merge, the rewritten branch is not accepted.
    rows, _ = _verify(root, Api(x, v, "feature/v4", [], run_branch="feature/v4"), f"v{v}", _beta_attest([]))
    assert outcomes(rows)["on branch"] == "FAIL" and outcomes(rows)["reviewed"] == "FAIL"


def test_verify_beta_from_main_without_a_build_run_lookup(tmp_path):
    """A beta cut from main: the release run is on main; verify needs no --branch."""
    v = "4.0.0-beta.1"
    root, x = _harness_repo(tmp_path, v)
    _release_commit(root, "main", v)
    seen = []
    rows, _ = _verify(root, Api(x, v, "main", [check("Final verdict")]), f"v{v}", _beta_attest(seen))
    assert R.exit_code(rows) == 0 and set(seen) == {"refs/heads/main"}, R.render(rows)
