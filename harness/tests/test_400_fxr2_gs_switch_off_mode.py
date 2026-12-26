"""4.0.0 FXR2-GS, GATE-7: a check a pull request switches off (`enabled: false`) is still checked in that
pull request, with the mode the base commit gave it: a check that warned there warns, not blocks."""
from __future__ import annotations

import argparse

import pytest
from test_400_inta_switch_off import _rollout as rollout_text
from test_400_inta_switch_off import repo  # noqa: F401 - fixture
from test_400_n4_policy import OFF, PR_IDS, _all_pass, _rollout, _verdict

from harnesslib import __main__ as M
from harnesslib import policy as P
from harnesslib import result as R


def _fail_pr09(tmp_path, config_dir):
    _rollout(config_dir, {"PR-09": OFF})
    _all_pass(tmp_path / "res", [c for c in PR_IDS if c != "PR-09"])
    R.finish(tmp_path / "res", "PR-09", "FAIL", "sdk_outdated", 0, 1, new_findings=1)


def test_self_switched_off_check_keeps_its_base_warn_mode(tmp_path, config_dir):
    _fail_pr09(tmp_path, config_dir)
    base = P.Rollout(0.0, {"PR-09": P.parse_mode("PR-09", {"mode": "warn", "note": "no SDK pin yet"})}, P.parse_mode("default", "block"))
    v = _verdict(tmp_path, config_dir, base_switched_off=set(), base_rollout=base)
    row = next(r for r in v.rows if r.check_id == "PR-09")
    assert row.outcome == "WARN" and v.overall != "FAIL", (row.outcome, v.overall)
    assert "base commit's mode (warn" in row.detail


def test_self_switched_off_check_blocks_when_the_base_blocked_or_is_unknown(tmp_path, config_dir):
    _fail_pr09(tmp_path, config_dir)
    base = P.Rollout(0.0, {}, P.parse_mode("default", "block"))
    for kw in ({"base_rollout": base}, {}):
        v = _verdict(tmp_path, config_dir, base_switched_off=set(), **kw)
        assert next(r for r in v.rows if r.check_id == "PR-09").outcome == "BLOCK" and v.overall == "FAIL"


def test_base_rollout_is_read_from_the_base_commit(repo):  # noqa: F811
    warn = {"mode": "warn", "note": "no SDK pin yet", "owner": "lead"}
    base = repo.commit({".harness/rollout.yml": rollout_text({"PR-09": warn})})
    repo.commit({".harness/rollout.yml": rollout_text({"PR-09": {"enabled": False, "owner": "lead", "note": "x"}})})
    r = M._base_rollout(base)
    assert r is not None and r.gate("PR-09").kind == "warn"
    assert M._base_rollout("") is None                      # a push
    assert M._base_rollout("1" * 40).unreadable              # an unreadable base: block (4.0.0-beta.6)


def test_base_rollout_with_a_value_that_does_not_parse_blocks_that_check(repo, tmp_path, config_dir):  # noqa: F811
    # 4.0.0-beta.6: the entry is recorded as unread (judged block), not the whole base dropped.
    base = repo.commit({".harness/rollout.yml": rollout_text({"PR-09": {"mode": "sometimes"}})})
    r = M._base_rollout(base)
    assert r is not None and "PR-09" in r.unread
    _fail_pr09(tmp_path, config_dir)
    v = _verdict(tmp_path, config_dir, base_switched_off=set(), base_rollout=r)
    assert next(x for x in v.rows if x.check_id == "PR-09").outcome == "BLOCK"


def test_cmd_aggregate_passes_the_base_rollout(repo, monkeypatch, tmp_path):  # noqa: F811
    warn = {"mode": "warn", "note": "no SDK pin yet", "owner": "lead"}
    base = repo.commit({".harness/rollout.yml": rollout_text({"PR-09": warn})})
    repo.commit({".harness/rollout.yml": rollout_text({"PR-09": OFF})})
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
    assert seen["base_rollout"].gate("PR-09").kind == "warn"
