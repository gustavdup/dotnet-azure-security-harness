"""4.0.0 FX-R1b (DOCS-2): the documented channel command works from a harness clone.

`cd harness/lib && PYTHONPATH=. python3.12 -P -m harnesslib.channel set --repo-dir APP --channel beta`:
-P keeps the current folder off the import path (PYTHONPATH=. finds harnesslib), and --source defaults
to the image's SOURCE file, else the clone's github.com origin remote; with neither the command stops
(exit 3) and asks for --source. All offline: a scratch clone, a scratch app folder, and a fake GitHub
API loaded through sitecustomize (the command itself is run as documented).
"""
import json
import os
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from harnesslib import channel as C
from harnesslib import versions as V

ROOT = Path(__file__).resolve().parents[2]
SRC = "acme/harness"
SHA_OLD, SHA_B1 = "4" * 40, "2" * 40
# Remote URLs are built from parts so the repo's own URL and address scans (test_no_hardcoded_repo)
# do not read these fixtures as real ones.
HOST = "github" + ".com"
HTTPS = f"https://{HOST}/"
SSH = "git" + "@" + HOST + ":"


def _git(*args, cwd):
    subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True)


def _clone(tmp_path, origin=HTTPS + "acme/harness.git"):
    """A harness clone: harness/lib/harnesslib and harness/config, a git repo with `origin`, no SOURCE."""
    clone = tmp_path / "harness-clone"
    shutil.copytree(ROOT / "harness" / "lib" / "harnesslib", clone / "harness" / "lib" / "harnesslib",
                    ignore=shutil.ignore_patterns("__pycache__"))
    shutil.copytree(ROOT / "harness" / "config", clone / "harness" / "config")
    _git("init", "-q", cwd=clone)
    if origin:
        _git("remote", "add", "origin", origin, cwd=clone)
    return clone


def _app(tmp_path):
    app = tmp_path / "APP"
    wf = app / ".github" / "workflows"
    wf.mkdir(parents=True)
    (wf / "pr-gate.yml").write_text(
        "on: pull_request\njobs:\n  harness:\n"
        f"    uses: {SRC}/.github/workflows/pr-gate.yml@{SHA_OLD} # v3.4.0\n")
    (app / ".harness").mkdir()
    shutil.copy(ROOT / "harness" / "templates" / "settings" / "updates.yml", app / ".harness" / "updates.yml")
    shutil.copy(ROOT / "harness" / "templates" / "dependabot" / "dependabot.yml", app / ".github" / "dependabot.yml")
    return app


def _fake_github(tmp_path):
    """sitecustomize that answers the release and tag lookups for acme/harness (no network)."""
    shim = tmp_path / "shim"
    shim.mkdir()
    releases = [{"tag_name": "v3.4.0", "prerelease": False, "published_at": "2026-11-01T00:00:00Z"},
                {"tag_name": "v4.0.0-beta.1", "prerelease": True, "published_at": "2026-12-20T00:00:00Z"}]
    tags = {"v3.4.0": SHA_OLD, "v4.0.0-beta.1": SHA_B1}
    (shim / "sitecustomize.py").write_text(
        "import json\n"
        "from harnesslib import releasecheck\n"
        f"RELEASES = json.loads({json.dumps(json.dumps(releases))})\n"
        f"TAGS = json.loads({json.dumps(json.dumps(tags))})\n"
        "def fake(path):\n"
        f"    if path.startswith('/repos/{SRC}/releases'):\n"
        "        return 200, RELEASES\n"
        f"    if path.startswith('/repos/{SRC}/git/ref/tags/'):\n"
        "        sha = TAGS.get(path.rsplit('/', 1)[1])\n"
        "        return (200, {'object': {'type': 'commit', 'sha': sha}}) if sha else (404, None)\n"
        "    return 404, None\n"
        "releasecheck.live_gh_get = fake\n")
    return shim


def _documented(channel: str, app: Path, shim: Path) -> str:
    """V.CHANNEL_SET_COMMAND as the docs show it, with the app folder, this interpreter and the fake
    GitHub on the path filled in."""
    cmd = f"{V.CHANNEL_SET_COMMAND} {channel}"
    assert cmd.startswith("cd harness/lib && PYTHONPATH=. python3.12 -P -m harnesslib.channel set ")
    return (cmd.replace("/path/to/APP", shlex.quote(str(app)))
               .replace("PYTHONPATH=.", f"PYTHONPATH=.:{shlex.quote(str(shim))}")
               .replace(" python3.12 ", f" {shlex.quote(sys.executable)} "))


def _env():
    env = {k: v for k, v in os.environ.items() if k not in ("HARNESS_HOME", "PYTHONPATH", "PYTHONSAFEPATH")}
    return env


def test_documented_command_sets_the_beta_channel_from_a_clone(tmp_path):
    clone, app, shim = _clone(tmp_path), _app(tmp_path), _fake_github(tmp_path)
    p = subprocess.run(_documented("beta", app, shim), shell=True, cwd=clone, env=_env(),
                       capture_output=True, text=True, timeout=120)
    assert p.returncode == 0, p.stdout + p.stderr
    assert "harness_channel: beta; pin v4.0.0-beta.1 (from v3.4.0)" in p.stdout
    assert yaml.safe_load((app / ".harness" / "updates.yml").read_text())["harness_channel"] == "beta"
    assert f"@{SHA_B1} # v4.0.0-beta.1" in (app / ".github" / "workflows" / "pr-gate.yml").read_text()


def test_show_reads_the_pins_through_the_origin_remote(tmp_path):
    clone, app = _clone(tmp_path, origin=SSH + "acme/harness.git"), _app(tmp_path)
    p = subprocess.run([sys.executable, "-P", "-m", "harnesslib.channel", "show", "--repo-dir", str(app)],
                       cwd=clone / "harness" / "lib", env={**_env(), "PYTHONPATH": "."},
                       capture_output=True, text=True, timeout=120)
    assert p.returncode == 0, p.stdout + p.stderr
    assert "harness_channel: stable; callers pin v3.4.0" in p.stdout


def test_without_pythonpath_the_old_form_fails(tmp_path):
    """Why the docs carry PYTHONPATH=.: -P alone does not find harnesslib from harness/lib."""
    clone = _clone(tmp_path)
    p = subprocess.run([sys.executable, "-P", "-m", "harnesslib.channel", "show"],
                       cwd=clone / "harness" / "lib", env=_env(), capture_output=True, text=True, timeout=120)
    assert p.returncode != 0 and "No module named 'harnesslib'" in p.stderr


def test_no_source_and_no_origin_is_a_clear_error(tmp_path):
    clone, app, shim = _clone(tmp_path, origin=None), _app(tmp_path), _fake_github(tmp_path)
    p = subprocess.run(_documented("beta", app, shim), shell=True, cwd=clone, env=_env(),
                       capture_output=True, text=True, timeout=120)
    assert p.returncode == 3, p.stdout + p.stderr
    assert "--source" in p.stdout and "origin" in p.stdout and "SOURCE" in p.stdout
    assert yaml.safe_load((app / ".harness" / "updates.yml").read_text())["harness_channel"] == "stable"


@pytest.mark.parametrize("url,want", [
    (HTTPS + "acme/harness.git", "acme/harness"),
    (HTTPS + "acme/harness", "acme/harness"),
    ("https://x-access-token" + "@" + HOST + "/acme/harness.git", "acme/harness"),
    (SSH + "acme/harness.git", "acme/harness"),
    ("ssh://" + SSH.replace(":", "/") + "acme/my.harness.git", "acme/my.harness"),
    ("https://gitlab.com/acme/harness.git", ""),
    ("/some/local/path", ""),
])
def test_origin_repo(tmp_path, url, want):
    _git("init", "-q", cwd=tmp_path)
    _git("remote", "add", "origin", url, cwd=tmp_path)
    assert C.origin_repo(tmp_path) == want


def test_source_file_wins_over_origin(tmp_path, monkeypatch):
    clone = _clone(tmp_path)
    (clone / "harness" / "SOURCE").write_text("other/harness\n")
    monkeypatch.setenv("HARNESS_HOME", str(clone / "harness"))
    assert C.default_source() == "other/harness"
    (clone / "harness" / "SOURCE").unlink()
    assert C.default_source() == SRC


def test_messages_and_the_settings_comment_show_the_working_command():
    assert V.CHANNEL_SET_COMMAND in V.pin_channel_problem("4.0.0-beta.1", "stable")
    note = V.harness_release_state("4.0.0-beta.1", [("v4.0.0-beta.1", True), ("v4.0.0", False)], "beta")[2]
    assert V.CHANNEL_SET_COMMAND in note
    assert V.CHANNEL_SET_COMMAND in C.write_channel("version: 1\n", "beta")
