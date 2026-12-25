"""The product-repo install/upgrade command (harness/bin/install-callers, harnesslib.install): offline,
with a scratch harness clone (annotated release tag, github.com origin) and a scratch app repo."""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from harnesslib import install as I

HARNESS = Path(__file__).resolve().parents[1]
HOST = "github" + ".com"     # remote URLs of the scratch clones (built, so no repo URL sits in the source)
GIT = ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false",
       "-c", "tag.gpgsign=false", "-c", "init.defaultBranch=main"]


def git(path: Path, *args: str) -> str:
    return subprocess.run([*GIT, "-C", str(path), *args], check=True, capture_output=True, text=True).stdout.strip()


def _harness(tmp: Path, version: str = "4.0.0", origin: str = f"https://{HOST}/acme/harness.git") -> tuple[Path, str]:
    root = tmp / "h"
    home = root / "harness"
    (home / "templates").mkdir(parents=True)
    shutil.copytree(HARNESS / "templates" / "caller", home / "templates" / "caller")
    (home / "VERSION").write_text(version + "\n")
    git(root, "init", "-q")
    if origin:
        git(root, "remote", "add", "origin", origin)
    git(root, "add", "-A")
    git(root, "commit", "-q", "-m", "release")
    git(root, "tag", "-a", f"v{version}", "-m", f"v{version}")
    return home, git(root, "rev-parse", "HEAD")


def _app(tmp: Path, files: dict | None = None, name: str = "app") -> Path:
    app = tmp / name
    app.mkdir()
    git(app, "init", "-q")
    git(app, "remote", "add", "origin", "git" + f"@{HOST}:acme/app.git")
    (app / "README.md").write_text("app\n")
    for rel, text in (files or {}).items():
        (app / rel).parent.mkdir(parents=True, exist_ok=True)
        (app / rel).write_text(text)
    git(app, "add", "-A")
    git(app, "commit", "-q", "-m", "init")
    return app


def _run(app: Path, home: Path, *args: str, lk=None) -> tuple[int, str]:
    lines: list = []
    code = I.run(["--repo-dir", str(app), *args], home=home, lk=lk, out=lines.append)
    return code, "\n".join(lines)


def _wf(app: Path) -> dict:
    d = app / ".github" / "workflows"
    return {p.name: p.read_text() for p in sorted(d.glob("*.yml"))} if d.is_dir() else {}


def test_dry_run_writes_nothing_and_prints_the_plan(tmp_path):
    home, sha = _harness(tmp_path)
    app = _app(tmp_path)
    code, text = _run(app, home)
    assert code == 0, text
    assert _wf(app) == {} and git(app, "status", "--porcelain") == ""
    assert f"harness acme/harness v4.0.0 at {sha} (source: the origin remote of this clone)" in text
    assert "add    .github/workflows/pr-gate.yml" in text and "Dry run: nothing written" in text
    assert "skip   .github/workflows/self-improve.yml: optional" in text
    assert "init --repo acme/app --harness-source acme/harness" in text


def test_apply_pins_every_caller_and_a_second_run_changes_nothing(tmp_path):
    home, sha = _harness(tmp_path)
    app = _app(tmp_path)
    code, text = _run(app, home, "--apply")
    assert code == 0, text
    files = _wf(app)
    templates = {p.name for p in (HARNESS / "templates" / "caller").glob("*.yml")}
    assert set(files) == templates - {"self-improve.yml", "self-improve-pr.yml"}
    for name, body in files.items():
        uses = [line for line in body.splitlines() if "/.github/workflows/" in line and "uses:" in line]
        assert uses, name
        for line in uses:
            # the gate caller also calls the add-on's addon-integrity.yml at the same pin (its caller part)
            called = "addon-integrity.yml" if name == "pr-gate.yml" and "/addon-integrity.yml@" in line else name
            assert f"acme/harness/.github/workflows/{called}@{sha} # v4.0.0" in line, line
        assert "OWNER/" not in "\n".join(uses) and "CHANGE-ME" not in "\n".join(uses)
    assert "differs from" not in text
    git(app, "add", "-A")
    git(app, "commit", "-q", "-m", "callers")
    code, text = _run(app, home, "--apply")
    assert code == 0 and "Nothing to change." in text and _wf(app) == files
    assert "ok     .github/workflows/pr-gate.yml (already v4.0.0)" in text


def test_self_improve_only_on_request(tmp_path):
    home, sha = _harness(tmp_path)
    app = _app(tmp_path)
    assert _run(app, home, "--apply", "--self-improve")[0] == 0
    assert f"@{sha} # v4.0.0" in _wf(app)["self-improve.yml"]
    assert f"self-improve.yml@{sha} # v4.0.0" in _wf(app)["self-improve-pr.yml"]


def test_a_repo_with_the_self_improve_caller_gets_the_pr_caller_too(tmp_path):
    home, sha = _harness(tmp_path)
    old = (HARNESS / "templates" / "caller" / "self-improve.yml").read_text().replace("OWNER/HARNESS", "acme/harness")
    old = old.replace("CHANGE-ME-40-char-commit-sha # vX.Y.Z", "a" * 40 + " # v4.0.0-beta.1")
    app = _app(tmp_path, {".github/workflows/self-improve.yml": old})
    code, text = _run(app, home, "--apply")
    assert code == 0, text
    assert f"self-improve.yml@{sha} # v4.0.0" in _wf(app)["self-improve-pr.yml"]


def test_upgrade_repins_and_keeps_the_teams_branch_and_edits(tmp_path):
    home, sha = _harness(tmp_path)
    old = (HARNESS / "templates" / "caller" / "pr-gate.yml").read_text()
    old = old.replace("OWNER/HARNESS", "acme/harness").replace(
        "CHANGE-ME-40-char-commit-sha # vX.Y.Z", "a" * 40 + " # v3.4.0").replace("branches: [main]", "branches: [develop]")
    app = _app(tmp_path, {".github/workflows/pr-gate.yml": old})
    code, text = _run(app, home, "--apply")
    assert code == 0, text
    files = _wf(app)
    assert "repin  .github/workflows/pr-gate.yml (v3.4.0 -> v4.0.0)" in text
    assert f"acme/harness/.github/workflows/pr-gate.yml@{sha} # v4.0.0" in files["pr-gate.yml"]
    assert "branches: [develop]" in files["pr-gate.yml"] and "branches: [main]" not in files["pr-gate.yml"]
    # a caller added now takes the branch the repo's other callers name
    assert "branches: [develop]" in files["codeql.yml"]
    assert "differs from" not in text


def test_upgrade_reports_a_caller_that_differs_from_the_template(tmp_path):
    home, _ = _harness(tmp_path)
    old = (HARNESS / "templates" / "caller" / "repo-nightly.yml").read_text().replace(
        "OWNER/HARNESS", "acme/harness")
    old = "\n".join(line for line in old.splitlines() if "issues:" not in line) + "\n"
    app = _app(tmp_path, {".github/workflows/repo-nightly.yml": old})
    code, text = _run(app, home)
    assert code == 0
    assert "repo-nightly.yml differs from the v4.0.0 template besides the pin" in text


def test_other_harness_repo_left_alone_unless_replaced(tmp_path):
    home, sha = _harness(tmp_path)
    old = (HARNESS / "templates" / "caller" / "repo-watch.yml").read_text().replace(
        "OWNER/HARNESS", "acme/old-harness").replace("CHANGE-ME-40-char-commit-sha", "b" * 40)
    app = _app(tmp_path, {".github/workflows/repo-watch.yml": old})
    # FXR2 SETUPREL2-3: no existing caller calls this harness, one calls another: refused, nothing written.
    code, text = _run(app, home, "--apply")
    assert code == 1 and "no caller calls acme/harness" in text and "--replace-source acme/old-harness" in text
    assert _wf(app) == {"repo-watch.yml": old}
    code, text = _run(app, home, "--apply", "--replace-source", "acme/old-harness")
    assert code == 0 and f"acme/harness/.github/workflows/repo-watch.yml@{sha} # v4.0.0" in _wf(app)["repo-watch.yml"]


def test_dirty_or_non_git_target_is_refused(tmp_path):
    home, _ = _harness(tmp_path)
    app = _app(tmp_path)
    (app / "README.md").write_text("changed\n")
    code, text = _run(app, home, "--apply")
    assert code == 1 and "uncommitted changes" in text and _wf(app) == {}
    plain = tmp_path / "plain"
    plain.mkdir()
    code, text = _run(plain, home, "--apply")
    assert code == 1 and "not a git checkout" in text


def test_unknown_version_and_wrong_checkout_are_refused(tmp_path):
    home, _ = _harness(tmp_path)
    app = _app(tmp_path)
    code, text = _run(app, home, "--version", "9.9.9")
    assert code == 1 and "unknown version v9.9.9" in text
    code, text = _run(app, home, "--version", "not-a-version")
    assert code == 3 and "unknown version" in text
    (home / "VERSION").write_text("4.0.1\n")
    git(home.parent, "commit", "-q", "-am", "later")
    code, text = _run(app, home, "--version", "4.0.0")
    assert code == 1 and "not v4.0.0" in text and "git checkout v4.0.0" in text and _wf(app) == {}


def test_source_file_wins_over_origin_and_no_source_is_a_clear_error(tmp_path):
    home, _ = _harness(tmp_path)
    (home / "SOURCE").write_text("acme/released\n")
    app = _app(tmp_path)
    code, text = _run(app, home)
    assert code == 0 and "harness acme/released v4.0.0" in text and "(source: the release's harness/SOURCE)" in text
    code, text = _run(app, home, "--source", "acme/explicit")
    assert code == 0 and "harness acme/explicit" in text

    t2 = tmp_path / "two"
    t2.mkdir()
    home2, _ = _harness(t2, origin="")
    code, text = _run(_app(t2), home2)
    assert code == 3 and "cannot tell which repo the harness comes from" in text and "--source OWNER/REPO" in text


def test_beta_sets_the_channel(tmp_path):
    home, sha = _harness(tmp_path, version="4.0.0-beta.1")
    updates = (HARNESS / "templates" / "settings" / "updates.yml").read_text()
    app = _app(tmp_path, {".harness/updates.yml": updates})
    code, text = _run(app, home, "--apply")
    assert code == 0, text
    assert "harness_channel: beta" in (app / ".harness" / "updates.yml").read_text()
    assert f"@{sha} # v4.0.0-beta.1" in _wf(app)["pr-gate.yml"]
    app2 = _app(tmp_path, name="app2")
    code, text = _run(app2, home)
    assert code == 0 and "set harness_channel: beta in .harness/updates.yml" in text


def test_baseline_next_step_for_an_existing_repo(tmp_path):
    home, _ = _harness(tmp_path)
    app = _app(tmp_path, {".harness/baseline.toml": "[actions]\npatterns_allowed = []\n"})
    code, text = _run(app, home)
    assert code == 0 and 'add "acme/harness/.github/workflows/*@*" to patterns_allowed' in text
    app2 = _app(tmp_path, name="app2", files={".harness/baseline.toml": '[actions]\npatterns_allowed = ["acme/harness/.github/workflows/*@*"]\n'})
    assert "already allows acme/harness/.github/workflows/*@*" in _run(app2, home)[1]


class _FakeTags:
    def __init__(self, tags: dict):
        self.tags = tags

    def __call__(self, path: str):
        name = path.rsplit("/", 1)[-1]
        if "/git/ref/tags/" in path:
            sha = self.tags.get(name)
            return (200, {"object": {"type": "commit", "sha": sha}}) if sha else (404, {})
        return 404, {}


def test_released_image_reads_the_tag_from_github(tmp_path):
    from harnesslib import versions as V
    home = tmp_path / "image" / "harness"
    (home / "templates").mkdir(parents=True)
    shutil.copytree(HARNESS / "templates" / "caller", home / "templates" / "caller")
    (home / "VERSION").write_text("4.0.0\n")
    (home / "SOURCE").write_text("acme/harness\n")
    app = _app(tmp_path)
    lk = V.Lookups(gh_get=_FakeTags({"v4.0.0": "c" * 40}), http_json=None)
    code, text = _run(app, home, lk=lk)
    assert code == 0 and f"at {'c' * 40}" in text
    code, text = _run(app, home, "--version", "4.0.1", lk=lk)
    assert code == 1 and "acme/harness has no tag v4.0.1" in text


def test_documented_command_runs_from_a_scratch_folder(tmp_path):
    """The README form: python3.12 HARNESS/harness/bin/install-callers ... from any folder."""
    home, sha = _harness(tmp_path)
    app = _app(tmp_path)
    script = HARNESS / "bin" / "install-callers"
    env = {k: v for k, v in os.environ.items() if k not in ("PYTHONPATH",)}
    r = subprocess.run([sys.executable, "-P", str(script), "--help"], cwd=tmp_path, capture_output=True, text=True, env=env)
    assert r.returncode == 0 and "--apply" in r.stdout and "--repo-dir" in r.stdout
    env["HARNESS_HOME"] = str(home)
    r = subprocess.run([sys.executable, "-P", str(script), "--repo-dir", str(app), "--apply"], cwd=tmp_path,
                       capture_output=True, text=True, env=env)
    assert r.returncode == 0, r.stdout + r.stderr
    assert f"@{sha} # v4.0.0" in _wf(app)["pr-gate.yml"]


def test_a_foreign_caller_next_to_own_ones_is_reported_as_other(tmp_path):
    # FXR2 SETUPREL2-3: never "ok, already vX" for a caller that was not moved.
    home, sha = _harness(tmp_path)
    tpl = HARNESS / "templates" / "caller"
    own = tpl.joinpath("pr-gate.yml").read_text().replace("OWNER/HARNESS", "acme/harness").replace(
        "CHANGE-ME-40-char-commit-sha", sha).replace("# vX.Y.Z", "# v4.0.0")
    old = tpl.joinpath("repo-watch.yml").read_text().replace("OWNER/HARNESS", "acme/old-harness").replace(
        "CHANGE-ME-40-char-commit-sha", "b" * 40)
    app = _app(tmp_path, {".github/workflows/pr-gate.yml": own, ".github/workflows/repo-watch.yml": old})
    code, text = _run(app, home)
    assert code == 0
    assert "other  .github/workflows/repo-watch.yml: calls acme/old-harness (not changed)" in text, text
    assert "ok     .github/workflows/repo-watch.yml" not in text


def test_a_renamed_caller_is_repinned_where_it_is_and_not_duplicated(tmp_path):
    # FXR2 SETUPREL2-4: a team's security-gate.yml calls the gate; no second pr-gate.yml is added.
    home, sha = _harness(tmp_path)
    old = (HARNESS / "templates" / "caller" / "pr-gate.yml").read_text().replace("OWNER/HARNESS", "acme/harness").replace(
        "CHANGE-ME-40-char-commit-sha", "c" * 40).replace("# vX.Y.Z", "# v3.4.3")
    app = _app(tmp_path, {".github/workflows/security-gate.yml": old})
    code, text = _run(app, home, "--apply")
    assert code == 0, text
    wf = _wf(app)
    assert "pr-gate.yml" not in wf and "keep   .github/workflows/pr-gate.yml: not added, security-gate.yml" in text
    assert f"acme/harness/.github/workflows/pr-gate.yml@{sha} # v4.0.0" in wf["security-gate.yml"]
    assert "repin  .github/workflows/security-gate.yml (v3.4.3 -> v4.0.0)" in text


def test_a_gate_call_under_another_job_id_is_refused_with_the_rename_to_make(tmp_path):
    # Review of #330, N2: the verdict jobs read needs.harness; the pin check refuses any other id.
    home, _sha = _harness(tmp_path)
    old = (HARNESS / "templates" / "caller" / "pr-gate.yml").read_text().replace("OWNER/HARNESS", "acme/harness").replace(
        "CHANGE-ME-40-char-commit-sha # vX.Y.Z", "a" * 40 + " # v3.4.0")
    old = old.replace("\n  harness:\n", "\n  gate:\n", 1).replace("needs.harness.", "needs.gate.").replace("needs: [harness]", "needs: [gate]")
    app = _app(tmp_path, {".github/workflows/pr-gate.yml": old})
    code, text = _run(app, home, "--apply")
    assert code != 0
    assert "the job that calls acme/harness's pr-gate.yml is `gate`" in text and "Rename `gate` to `harness`" in text
    assert "Nothing was written" in text and _wf(app)["pr-gate.yml"] == old


def test_a_gate_call_under_another_job_id_is_refused_when_the_source_moves_too(tmp_path):
    home, _sha = _harness(tmp_path)
    old = (HARNESS / "templates" / "caller" / "pr-gate.yml").read_text().replace("OWNER/HARNESS", "old/harness").replace(
        "CHANGE-ME-40-char-commit-sha # vX.Y.Z", "a" * 40 + " # v3.4.0")
    old = old.replace("\n  harness:\n", "\n  gate:\n", 1).replace("needs.harness.", "needs.gate.").replace("needs: [harness]", "needs: [gate]")
    app = _app(tmp_path, {".github/workflows/pr-gate.yml": old})
    code, text = _run(app, home, "--apply", "--replace-source", "old/harness")
    assert code != 0 and "Rename `gate` to `harness`" in text and _wf(app)["pr-gate.yml"] == old
