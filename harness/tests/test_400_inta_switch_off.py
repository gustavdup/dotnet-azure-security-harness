"""4.0.0 integration (INT-A): a check switched off in rollout.yml (`enabled: false`, N4) counts from the
base commit on a pull request, so a pull request cannot switch a check off for itself; the full scan
shows such a check as "off"."""
from __future__ import annotations

import argparse
import os
import subprocess
from pathlib import Path

import pytest
import yaml

from harnesslib import __main__ as M
from harnesslib import fullscan

HARNESS = Path(__file__).resolve().parents[1]
OFF = {"enabled": False, "owner": "lead", "note": "no app tests yet"}


def _git(root: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True, text=True,
                          env={**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t", "GIT_COMMITTER_NAME": "t",
                               "GIT_COMMITTER_EMAIL": "t@t"}).stdout.strip()


def _rollout(gates: dict) -> str:
    return yaml.safe_dump({"version": 1, "default": "block", "gates": gates})


@pytest.fixture
def repo(tmp_path, monkeypatch):
    root = tmp_path / "repo"
    (root / ".harness").mkdir(parents=True)
    _git(root, "init", "-q", "-b", "main")

    def commit(files: dict) -> str:
        for rel, text in files.items():
            f = root / rel
            if text is None:
                f.unlink()
                continue
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_text(text)
        _git(root, "add", "-A")
        _git(root, "commit", "-q", "--allow-empty", "-m", "c")
        return _git(root, "rev-parse", "HEAD")
    monkeypatch.setattr(M, "REPO", root)
    monkeypatch.setattr(M, "SETTINGS", root / ".harness")
    monkeypatch.setattr(M, "CENTRAL", HARNESS / "config")
    monkeypatch.delenv("HARNESS_SETTINGS_DIR", raising=False)
    monkeypatch.delenv("HARNESS_BASE_REF", raising=False)
    return argparse.Namespace(root=root, commit=commit)


def test_a_push_lets_the_runs_own_rollout_decide(repo):
    repo.commit({".harness/rollout.yml": _rollout({"PR-06": OFF})})
    assert M._base_switched_off("") == (None, "")


def test_the_base_commits_switches_count_not_the_pull_requests(repo):
    base = repo.commit({".harness/rollout.yml": _rollout({"PR-09": OFF})})
    repo.commit({".harness/rollout.yml": _rollout({"PR-06": OFF})})        # the pull request switches PR-06 off
    off, note = M._base_switched_off(base)
    assert off == {"PR-09"} and note == ""


def test_a_base_without_rollout_switches_nothing_off(repo):
    base = repo.commit({".harness/app.yml": "version: 1\n"})
    repo.commit({".harness/rollout.yml": _rollout({"PR-06": OFF})})
    central = M.policy.load_yaml(HARNESS / "config" / "rollout.yml").get("gates") or {}
    assert not any(isinstance(g, dict) and g.get("enabled") is False for g in central.values())
    assert M._base_switched_off(base) == (set(), "")      # the harness default applied on the base


def test_a_first_install_switches_nothing_off(repo):
    base = repo.commit({"README.md": "app\n"})
    repo.commit({".harness/rollout.yml": _rollout({"PR-06": OFF})})
    assert M._base_switched_off(base) == (set(), "")


def test_an_unreadable_base_switches_nothing_off(repo):
    off, note = M._base_switched_off("1" * 40)
    assert off == set() and "no check counts as switched off" in note


def test_aggregate_gets_the_base_switches(repo, monkeypatch, tmp_path):
    base = repo.commit({".harness/rollout.yml": _rollout({})})
    repo.commit({".harness/rollout.yml": _rollout({"PR-06": OFF})})
    seen = {}

    class Stop(Exception):
        pass

    def fake(*args, **kw):
        seen.update(kw)
        raise Stop
    monkeypatch.setattr(M.A, "aggregate", fake)
    a = argparse.Namespace(digest=None, base_ref=base, results=str(tmp_path / "r"), workflow="pr-gate", event="pull_request",
                           findings=None, draft=False, light=False)
    with pytest.raises(Stop):
        M.cmd_aggregate(a)
    assert seen["base_switched_off"] == set()


def test_fullscan_shows_a_switched_off_check_as_off(tmp_path):
    s = tmp_path / "s"
    s.mkdir()
    (s / "rollout.yml").write_text(_rollout({fullscan.EXPECTED[0]: OFF}))
    modes = fullscan._gate_modes(s, HARNESS / "config")
    assert modes[fullscan.EXPECTED[0]] == "off"
