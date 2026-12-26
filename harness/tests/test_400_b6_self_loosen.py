"""4.0.0-beta.6 (test app BLOCKER 2): a pull request cannot loosen a rollout mode for itself.

On a pull request every FAIL is decided with the base commit's gate and with the pull request's gate,
both resolved by the running code (same unlisted defaults, same agent-added registry); the verdict blocks
if either blocks. Tightening applies at once. A pull request that changes only the settings rollout.yml is
judged by its own modes (it changes no code, so it adds no finding). `enabled: false` is unchanged
(GATE-7). The comment and report.md name every self-loosening at the top."""
from __future__ import annotations

import argparse
import json
import os
from dataclasses import asdict
from datetime import date, datetime, timezone
from pathlib import Path

import pytest
import yaml
from test_400_inta_switch_off import _git
from test_400_inta_switch_off import _rollout as rollout_text
from test_400_inta_switch_off import repo  # noqa: F401 - fixture
from test_aggregate import PR_IDS, _all_pass, _baselines

from harnesslib import __main__ as M
from harnesslib import agentadded as AA
from harnesslib import aggregate as A
from harnesslib import policy as P
from harnesslib import prcomment as PC
from harnesslib import report
from harnesslib import result as R

HARNESS = Path(__file__).resolve().parents[1]
NOW = datetime(2026, 12, 15, 10, 0, tzinfo=timezone.utc)
WARN_UNTIL = {"mode": "warn-until:2027-03-01", "owner": "[Dev lead]", "note": "tests being fixed"}
OFF = {"enabled": False, "owner": "[Dev lead]", "note": "no SDK pin in this repo"}


def _raw(config_dir) -> dict:
    return yaml.safe_load((config_dir / "rollout.yml").read_text()) or {}


def _write(config_dir, data: dict) -> None:
    (config_dir / "rollout.yml").write_text(yaml.safe_dump(data))


def _head(config_dir, gates: dict, drop=()) -> None:
    data = _raw(config_dir)
    data.setdefault("gates", {}).update(gates)
    for cid in drop:
        data["gates"].pop(cid, None)
    _write(config_dir, data)


def _base(config_dir, gates: dict | None = None, drop=()) -> P.Rollout:
    """The base side: the copy's rollout.yml as it is now, with `gates` changed, parsed like the base."""
    data = _raw(config_dir)
    data.setdefault("gates", {}).update(gates or {})
    for cid in drop:
        data["gates"].pop(cid, None)
    return P.parse_base_rollout(data, {})


def _fail(tmp_path, cid, new=0, backlog=0, **extra):
    _all_pass(tmp_path / "res", [c for c in PR_IDS if c != cid])
    R.finish(tmp_path / "res", cid, "FAIL", "found", 0, 1, new_findings=new, backlog_findings=backlog, **extra)


def _v(tmp_path, config_dir, now=NOW, **kw):
    return A.aggregate(tmp_path / "res", config_dir, "pr-gate", "pull_request", {}, now=now, repo_root=_baselines(config_dir), **kw)


def _row(v, cid):
    return next(r for r in v.rows if r.check_id == cid)


def _change(v, cid):
    return next((m for m in v.mode_changes if m["check_id"] == cid), None)


# --------------------------------------------------------------------------- 1 to 9: the stricter outcome


def test_01_block_to_warn_until_with_another_change_blocks(tmp_path, config_dir):
    base = _base(config_dir)
    _head(config_dir, {"PR-06": WARN_UNTIL})
    _fail(tmp_path, "PR-06", new=1)
    v = _v(tmp_path, config_dir, base_rollout=base)
    row = _row(v, "PR-06")
    assert (row.outcome, v.overall, v.exit_code) == ("BLOCK", "FAIL", A.EXIT_FAIL)
    assert row.mode == "block"
    assert "block -> warn-until:2027-03-01" in row.detail
    m = _change(v, "PR-06")
    assert m and m["applied"] == "base" and m["loosens"] and m["base"] == "block" and m["head"] == "warn-until:2027-03-01"


def test_02_block_to_warn_blocks(tmp_path, config_dir):
    base = _base(config_dir)
    _head(config_dir, {"PR-06": {"mode": "warn", "note": "flaky", "owner": "[Dev lead]"}})
    _fail(tmp_path, "PR-06", new=1)
    v = _v(tmp_path, config_dir, base_rollout=base)
    assert _row(v, "PR-06").outcome == "BLOCK" and v.overall == "FAIL"


def test_03_warn_until_moved_later_warns_before_the_base_date_and_blocks_on_it(tmp_path, config_dir):
    base = _base(config_dir, {"PR-01-CA": {"mode": "warn-until:2026-12-20", "owner": "[Dev lead]"}})
    _head(config_dir, {"PR-01-CA": {"mode": "warn-until:2027-03-01", "owner": "[Dev lead]"}})
    _fail(tmp_path, "PR-01-CA", new=2)
    v = _v(tmp_path, config_dir, base_rollout=base)
    row = _row(v, "PR-01-CA")
    assert row.outcome == "WARN" and v.overall == "PASS"
    assert row.mode == "warn-until:2026-12-20" and row.days_left == 5
    assert _change(v, "PR-01-CA")["loosens"]
    # "Blocks soon" counts from the base date, not the date this pull request asks for.
    assert any(u["check_id"] == "PR-01-CA" and u["date"] == "2026-12-20" for u in v.upcoming_blocks)
    assert any(g["check_id"] == "PR-01-CA" and g["flip_date"] == "2026-12-20" for g in v.warn_gates)
    v = _v(tmp_path, config_dir, now=datetime(2026, 12, 20, 10, tzinfo=timezone.utc), base_rollout=base)
    assert _row(v, "PR-01-CA").outcome == "BLOCK" and v.overall == "FAIL"


def test_04_block_to_block_new_and_backlog_date_moved_later_block(tmp_path, config_dir):
    base = _base(config_dir)
    _head(config_dir, {"PR-06": {"mode": "block-new", "owner": "[Dev lead]"}})
    _fail(tmp_path, "PR-06", backlog=2)
    assert _row(_v(tmp_path, config_dir, base_rollout=base), "PR-06").outcome == "BLOCK"

    later = datetime(2027, 1, 12, 10, tzinfo=timezone.utc)
    base = _base(config_dir, {"PR-02": {"mode": "block-new", "backlog_blocks_from": "2027-01-11"}})
    _head(config_dir, {"PR-02": {"mode": "block-new", "backlog_blocks_from": "2027-03-01"}})
    _fail(tmp_path, "PR-02", backlog=3)
    assert _row(_v(tmp_path, config_dir, now=later, base_rollout=base), "PR-02").outcome == "BLOCK"
    v = _v(tmp_path, config_dir, base_rollout=base)        # before the base date: warns, with the notice
    assert _row(v, "PR-02").outcome == "WARN" and _change(v, "PR-02")["loosens"]


def test_05_past_warn_until_to_block_new_blocks_the_backlog(tmp_path, config_dir):
    base = _base(config_dir, {"PR-01-CA": {"mode": "warn-until:2026-12-01"}})
    _head(config_dir, {"PR-01-CA": {"mode": "block-new", "owner": "[Dev lead]"}})
    _fail(tmp_path, "PR-01-CA", backlog=4)
    v = _v(tmp_path, config_dir, base_rollout=base)
    assert _row(v, "PR-01-CA").outcome == "BLOCK"
    assert P.looser(base.gate("PR-01-CA"), P.Gate("PR-01-CA", "block-new"), date(2026, 12, 15))


def test_06_entry_removed_to_a_looser_unlisted_default_is_judged_by_the_base(tmp_path, config_dir):
    base = _base(config_dir, {"PR-01-JS": {"mode": "block"}})
    _head(config_dir, {}, drop=["PR-01-JS"])
    _fail(tmp_path, "PR-01-JS", backlog=1)
    v = _v(tmp_path, config_dir, base_rollout=base)
    row = _row(v, "PR-01-JS")
    assert row.outcome == "BLOCK" and row.mode == "block"
    assert _change(v, "PR-01-JS")["head"] == "block-new"


def test_07_entry_added_for_an_unlisted_check_and_unlisted_dated_default(tmp_path, config_dir):
    base = _base(config_dir, drop=["PR-10"])                 # unlisted on the base: block
    _head(config_dir, {"PR-10": {"mode": "warn-until:2027-01-21"}})
    _fail(tmp_path, "PR-10", new=1)
    assert _row(_v(tmp_path, config_dir, base_rollout=base), "PR-10").outcome == "BLOCK"

    base = _base(config_dir, drop=["PR-07-DOCKER"])
    _head(config_dir, {}, drop=["PR-07-DOCKER"])
    _fail(tmp_path, "PR-07-DOCKER", new=1)
    v = _v(tmp_path, config_dir, base_rollout=base)
    assert _row(v, "PR-07-DOCKER").outcome == "WARN" and _change(v, "PR-07-DOCKER") is None


def test_08_tightening_applies_at_once_without_a_loosens_notice(tmp_path, config_dir):
    base = _base(config_dir)                                 # PR-01-CA warn-until:2027-01-11
    _head(config_dir, {"PR-01-CA": {"mode": "block", "owner": "[Dev lead]"}})
    _fail(tmp_path, "PR-01-CA", new=1)
    v = _v(tmp_path, config_dir, base_rollout=base)
    assert _row(v, "PR-01-CA").outcome == "BLOCK" and _row(v, "PR-01-CA").mode == "block"
    m = _change(v, "PR-01-CA")
    assert m and not m["loosens"] and m["applied"] == "head"
    assert not any("loosens" in t for t in A.mode_change_lines(asdict(v)))


def test_09_base_off_and_head_on_uses_the_head_mode(tmp_path, config_dir):
    base = _base(config_dir, {"PR-09": OFF})
    _fail(tmp_path, "PR-09", backlog=1)                      # PR-09 block-new on the head: backlog warns
    v = _v(tmp_path, config_dir, base_switched_off={"PR-09"}, base_rollout=base)
    assert _row(v, "PR-09").outcome == "WARN" and _change(v, "PR-09") is None


def test_09b_self_switch_off_is_still_judged_with_the_base_mode_and_named(tmp_path, config_dir):
    base = _base(config_dir)
    _head(config_dir, {"PR-09": OFF})
    _fail(tmp_path, "PR-09", new=1)
    for only in (False, True):                               # no rollout-only exemption for enabled: false
        v = _v(tmp_path, config_dir, base_switched_off=set(), base_rollout=base, rollout_only=only)
        assert _row(v, "PR-09").outcome == "BLOCK"
        m = _change(v, "PR-09")
        assert m and m["applied"] == "base" and m["head"].startswith("off")


# --------------------------------------------------------------------------- 10 to 13: exemption and bases


def test_10_rollout_only_pull_request_uses_its_own_modes(tmp_path, config_dir):
    base = _base(config_dir)
    _head(config_dir, {"PR-06": WARN_UNTIL})
    _fail(tmp_path, "PR-06", new=1)
    v = _v(tmp_path, config_dir, base_rollout=base, rollout_only=True)
    row = _row(v, "PR-06")
    assert (row.outcome, v.overall, v.exit_code) == ("WARN", "PASS", A.EXIT_PASS)
    assert row.mode == "warn-until:2027-03-01"
    m = _change(v, "PR-06")
    assert m["applied"] == "head" and m["loosens"] and m["rollout_only"]
    text = " ".join(A.mode_change_lines(asdict(v)))
    assert "changes only rollout.yml and loosens PR-06" in text and "A code owner must review it" in text


def test_11_rollout_plus_any_other_file_or_an_unreadable_diff_is_not_exempt(repo):  # noqa: F811
    base = repo.commit({".harness/rollout.yml": rollout_text({"PR-06": {"mode": "block"}})})
    for extra in ("docs/notes.md", ".harness/suppressions.yml", ".harness/baselines/wf.json"):
        repo.commit({".harness/rollout.yml": rollout_text({"PR-06": WARN_UNTIL}), extra: "x\n"})
        assert M._only_rollout_change(base) is False, extra
        _git(repo.root, "reset", "-q", "--hard", base)
    assert M._only_rollout_change("1" * 40) is False


def test_12_no_base_means_the_head_decides(tmp_path, config_dir, repo, monkeypatch):  # noqa: F811
    _head(config_dir, {"PR-06": WARN_UNTIL})
    _fail(tmp_path, "PR-06", new=1)
    v = _v(tmp_path, config_dir)
    assert _row(v, "PR-06").outcome == "WARN" and v.mode_changes == []
    first = repo.commit({"README.md": "app\n"})                          # no settings folder yet
    repo.commit({".harness/rollout.yml": rollout_text({"PR-06": WARN_UNTIL})})
    assert M._base_rollout("") is None                                  # a push
    assert M._base_rollout(first) is None                               # a first install
    monkeypatch.setenv("HARNESS_SETTINGS_DIR", str(tmp_path / "elsewhere"))
    (tmp_path / "elsewhere").mkdir()
    assert M._base_rollout(first) is None                               # settings outside the repo


def test_13_unreadable_base_fails_closed_unless_rollout_only(tmp_path, config_dir, repo):  # noqa: F811
    base_ref = repo.commit({".harness/rollout.yml": "gates: [unclosed\n"})
    repo.commit({".harness/rollout.yml": rollout_text({"PR-06": WARN_UNTIL})})
    bad = M._base_rollout(base_ref)
    assert bad is not None and bad.unreadable
    assert M._base_rollout("1" * 40).unreadable                         # a base that is not in the checkout
    _head(config_dir, {"PR-06": WARN_UNTIL})
    _fail(tmp_path, "PR-06", new=1)
    v = _v(tmp_path, config_dir, base_rollout=bad)
    assert _row(v, "PR-06").outcome == "BLOCK" and v.base_rollout_error
    assert "could not be read" in " ".join(A.mode_change_lines(asdict(v)))
    v = _v(tmp_path, config_dir, base_rollout=bad, rollout_only=True)
    assert _row(v, "PR-06").outcome == "WARN"
    text = " ".join(A.mode_change_lines(asdict(v)))
    assert "changes only rollout.yml, so this run used its modes" in text and "judged every failing check as block" not in text
    # A check whose unlisted default is looser than block (PR-07-DOCKER: warn-until its date) still blocks: the
    # unreadable base is judged block, not read as an empty file.
    _fail(tmp_path, "PR-07-DOCKER", new=1)
    assert _row(_v(tmp_path, config_dir, base_rollout=bad), "PR-07-DOCKER").outcome == "BLOCK"

    # One base entry that does not parse: only that check blocks.
    base = _base(config_dir, {"PR-06": {"mode": "sometimes"}})
    assert "PR-06" in base.unread
    _head(config_dir, {"PR-06": WARN_UNTIL})
    _all_pass(tmp_path / "res", PR_IDS)
    R.finish(tmp_path / "res", "PR-06", "FAIL", "found", 0, 1, new_findings=1)
    R.finish(tmp_path / "res", "PR-01-CA", "FAIL", "found", 0, 1, new_findings=1)
    v = _v(tmp_path, config_dir, base_rollout=base)
    assert _row(v, "PR-06").outcome == "BLOCK" and _row(v, "PR-01-CA").outcome == "WARN"
    # An unparsable entry for a check whose unlisted default is looser (PR-01-JS: block-new) is judged block,
    # not dropped to that default.
    base = _base(config_dir, {"PR-01-JS": {"mode": "sometimes"}})
    _fail(tmp_path, "PR-01-JS", backlog=1)
    assert _row(_v(tmp_path, config_dir, base_rollout=base), "PR-01-JS").outcome == "BLOCK"


# --------------------------------------------------------------------------- 14 to 16


def _with_pr99(config_dir, until="2027-02-17"):
    checks = config_dir / "checks.yml"
    text = checks.read_text()
    anchor = "      - { id: PR-11,"
    assert anchor in text
    checks.write_text(text.replace(anchor, '      - { id: PR-99, name: "Agent check", owner: "[Dev lead]", card: test-failure, '
                                           'job: build-test }\n' + anchor, 1))
    entry = {"check": "PR-99", "added": "2026-12-23", "backlog_blocks_from": until, "issue": 1}
    (config_dir / AA.FILE_NAME).write_text(yaml.safe_dump({"version": 1, "checks": [entry], "rules": [], "scans": []}))


def test_14_agent_added_check_keeps_block_new_inside_its_window(tmp_path, config_dir, repo, monkeypatch):  # noqa: F811
    _with_pr99(config_dir)
    monkeypatch.setattr(M, "CENTRAL", config_dir)
    base_ref = repo.commit({".harness/rollout.yml": rollout_text({})})
    repo.commit({".harness/rollout.yml": rollout_text({"PR-06": WARN_UNTIL})})
    base = M._base_rollout(base_ref)
    g = base.gate("PR-99")
    assert (g.kind, g.backlog_blocks_from) == ("block-new", date(2027, 2, 17))   # not block (D14)
    PR = PR_IDS + ["PR-99"]
    _all_pass(tmp_path / "res", [c for c in PR if c != "PR-99"])
    R.finish(tmp_path / "res", "PR-99", "FAIL", "backlog", 0, 1, backlog_findings=2)
    v = _v(tmp_path, config_dir, base_rollout=base)
    assert _row(v, "PR-99").outcome == "WARN" and _change(v, "PR-99") is None
    # A caller that forgets the registry still gets the same resolution on both sides.
    v = _v(tmp_path, config_dir, base_rollout=P.parse_base_rollout(_raw(config_dir), {}))
    assert _row(v, "PR-99").outcome == "WARN"
    R.finish(tmp_path / "res", "PR-99", "FAIL", scanners_window(), 0, 1, WINDOW_FINDINGS="2")
    assert _row(_v(tmp_path, config_dir, base_rollout=base), "PR-99").outcome == "WARN"


def scanners_window() -> str:
    from harnesslib import scanners
    return scanners.WINDOW_REASON


def test_15_head_lock_table_still_refuses_and_a_base_past_the_cap_parses(tmp_path, config_dir):
    base = _base(config_dir, {"PR-06": {"mode": "warn-until:2030-01-01"}})
    assert base.gate("PR-06").until == date(2030, 1, 1)
    _fail(tmp_path, "PR-06", new=1)
    v = _v(tmp_path, config_dir, base_rollout=base)
    assert v.overall == "FAIL" and _row(v, "PR-06").outcome == "BLOCK"      # tightened to block: head applies
    _head(config_dir, {"PR-04": {"mode": "warn-until:2027-01-01"}})
    v = _v(tmp_path, config_dir, base_rollout=_base(config_dir))
    assert v.overall == "CONFIG_ERROR"


def test_16_a_passing_loosened_check_still_carries_the_notice(tmp_path, config_dir):
    base = _base(config_dir)
    _head(config_dir, {"PR-06": WARN_UNTIL})
    _all_pass(tmp_path / "res", PR_IDS)
    v = _v(tmp_path, config_dir, base_rollout=base)
    assert v.overall == "PASS" and _change(v, "PR-06")["applied"] == "base"
    assert any("loosens PR-06 (block -> warn-until:2027-03-01)" in t for t in A.mode_change_lines(asdict(v)))


# --------------------------------------------------------------------------- 17: comment, report, verdict.json


def _hints():
    return PC.Hints.load(HARNESS / "config" / "fix-hints.yml")


def test_17_comment_and_report_put_the_notice_above_blocks_soon(tmp_path, config_dir):
    base = _base(config_dir, {"PR-01-CA": {"mode": "warn-until:2026-12-20", "owner": "[Dev lead]"}})
    _head(config_dir, {"PR-01-CA": {"mode": "warn-until:2027-03-01", "owner": "[Dev lead]"}})
    _fail(tmp_path, "PR-01-CA", new=2)
    v = _v(tmp_path, config_dir, base_rollout=base)
    d = json.loads(report.verdict_json(v))
    assert d["mode_changes"] and d["mode_changes"][0]["check_id"] == "PR-01-CA"
    body = PC.render(d, _hints(), PC.Context())
    md = report.markdown(v)
    for text in (body, md):
        i = text.index("This pull request loosens PR-01-CA (warn-until:2026-12-20 -&gt; warn-until:2027-03-01)")   # ">" escaped
        assert i < text.index("Blocks soon")
        assert "counts from the next pull request after this one merges" in text
        assert "judged PR-01-CA with the base mode" in text

    v = _v(tmp_path, config_dir, base_rollout=base, rollout_only=True)
    body = PC.render(json.loads(report.verdict_json(v)), _hints(), PC.Context())
    for text in (body, report.markdown(v)):
        assert "changes only rollout.yml and loosens PR-01-CA" in text and "this run used the new modes" in text


def test_17b_notice_text_is_escaped_and_old_verdicts_render():
    d = {"overall": "PASS", "rows": [], "mode_changes": [
        {"check_id": "PR-06", "base": "block", "head": "warn-until:2027-03-01 <img src=x> [x](http://e)", "applied": "base",
         "loosens": True, "rollout_only": False}, "not a dict"]}
    body = PC.render(d, _hints(), PC.Context())
    assert "<img" not in body and "loosens PR-06" in body
    assert "loosens" not in PC.render({"overall": "PASS", "rows": []}, _hints(), PC.Context())


# --------------------------------------------------------------------------- 18: the command line


@pytest.mark.parametrize("layout", [".harness", "config/harness"])
def test_18_only_rollout_change_follows_the_settings_folder(repo, monkeypatch, layout):  # noqa: F811
    # A product repo with its settings in the repo, wherever the caller's settings-dir points.
    monkeypatch.setattr(M, "SETTINGS", repo.root / layout)
    base = repo.commit({f"{layout}/rollout.yml": rollout_text({"PR-06": {"mode": "block"}}), f"{layout}/app.yml": "version: 1\n"})
    repo.commit({f"{layout}/rollout.yml": rollout_text({"PR-06": WARN_UNTIL})})
    assert M._only_rollout_change(base) is True
    repo.commit({f"{layout}/app.yml": "version: 1\n# x\n"})
    assert M._only_rollout_change(base) is False


def test_18d_harness_repo_layout_is_not_covered(repo, monkeypatch):  # noqa: F811
    """Known limit (not fixed here): the harness repo (and a team's copy of it) runs with settings-dir .harness
    and no .harness/rollout.yml, so its modes are the running harness's own harness/config/rollout.yml. The
    "base" side is that same file from the harness the pull request built: base and head are always equal, no
    mode change is seen, and no rollout-only exemption applies. Code-owner review and the Integrity add-on are
    the controls there."""
    cfg = repo.root / "harness" / "config"
    monkeypatch.setattr(M, "CENTRAL", cfg)
    base = repo.commit({".harness/app.yml": "version: 1\n", "harness/config/rollout.yml": rollout_text({"PR-06": {"mode": "block"}})})
    repo.commit({"harness/config/rollout.yml": rollout_text({"PR-06": WARN_UNTIL})})
    b = M._base_rollout(base)
    assert b is not None and b.gate("PR-06").kind == "warn-until"      # read from the running harness, not the base
    assert M._only_rollout_change(base) is False


def test_18e_a_hidden_submodule_change_defeats_the_exemption(repo):  # noqa: F811
    """A submodule whose .gitmodules entry says ignore = all is still a changed file (--ignore-submodules=none)."""
    base = repo.commit({".harness/rollout.yml": rollout_text({"PR-06": {"mode": "block"}}),
                        ".gitmodules": '[submodule "lib"]\n\tpath = lib\n\turl = ./lib\n\tignore = all\n'})
    (repo.root / "lib").mkdir()                                       # an uninitialised submodule: an empty folder
    _git(repo.root, "update-index", "--add", "--cacheinfo", f"160000,{'a' * 40},lib")
    base = repo.commit({})
    _git(repo.root, "update-index", "--cacheinfo", f"160000,{'b' * 40},lib")
    repo.commit({".harness/rollout.yml": rollout_text({"PR-06": WARN_UNTIL})})
    assert "lib" in _git(repo.root, "diff", "--name-only", "--ignore-submodules=none", base, "HEAD").split()
    assert M._only_rollout_change(base) is False


def test_18b_cmd_aggregate_passes_the_base_rollout_registry_and_exemption(repo, monkeypatch, tmp_path, config_dir):  # noqa: F811
    _with_pr99(config_dir)
    monkeypatch.setattr(M, "CENTRAL", config_dir)
    base = repo.commit({".harness/rollout.yml": rollout_text({"PR-06": {"mode": "block"}})})
    repo.commit({".harness/rollout.yml": rollout_text({"PR-06": WARN_UNTIL})})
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
    assert seen["base_rollout"].gate("PR-06").kind == "block"
    assert seen["base_rollout"].gate("PR-99").kind == "block-new"
    assert seen["rollout_only"] is True
    repo.commit({"src/app.cs": "x\n"})
    with pytest.raises(Stop):
        M.cmd_aggregate(a)
    assert seen["rollout_only"] is False


def test_18c_scope_changes_names_a_loosening(repo, monkeypatch, capsys):  # noqa: F811
    base = repo.commit({".harness/rollout.yml": rollout_text({"PR-06": {"mode": "block"}})})
    repo.commit({".harness/rollout.yml": rollout_text({"PR-06": WARN_UNTIL}), "src/app.cs": "x\n"})
    M.cmd_scope_changes(argparse.Namespace(base_ref=base))
    out = capsys.readouterr().out
    assert "This pull request changes what the gate checks" in out and "PR-06" in out and "block -> warn-until:2027-03-01" in out
    _git(repo.root, "reset", "-q", "--hard", base)
    repo.commit({".harness/rollout.yml": rollout_text({"PR-06": WARN_UNTIL})})
    M.cmd_scope_changes(argparse.Namespace(base_ref=base))
    out = capsys.readouterr().out
    assert "changes only rollout.yml" in out and "This pull request changes what the gate checks" not in out


# --------------------------------------------------------------------------- 19: same resolution on both sides


def test_19_base_side_with_an_empty_file_resolves_like_the_head(tmp_path, config_dir):
    _with_pr99(config_dir)
    reg = AA.load_central(config_dir)
    added = {e.check: e.backlog_blocks_from for e in reg.of("checks")}
    empty = tmp_path / "empty.yml"
    empty.write_text("version: 1\ndefault: block\n")
    head = P.load_rollout(empty, NOW, agent_added=reg)
    base = P.parse_base_rollout({}, added)
    ids = [c.id for wf in P.load_registry(config_dir / "checks.yml").workflows.values() for c in wf]
    assert "PR-99" in ids and len(ids) > 30
    for cid in ids:
        assert base.gate(cid) == head.gate(cid), cid


def test_19b_looser_compares_outcomes_not_names():
    t = date(2026, 12, 15)
    g = P.Gate
    assert P.looser(g("X", "block"), g("X", "warn"), t)
    assert not P.looser(g("X", "warn"), g("X", "block"), t)
    assert P.looser(g("X", "warn-until", until=date(2026, 12, 20)), g("X", "warn-until", until=date(2027, 1, 20)), t)
    assert not P.looser(g("X", "warn-until", until=date(2027, 1, 20)), g("X", "warn-until", until=date(2026, 12, 20)), t)
    # Not ordered: each is looser somewhere.
    a, b = g("X", "warn-until", until=date(2027, 1, 1)), g("X", "block-new")
    assert P.looser(a, b, t) and P.looser(b, a, t)
    assert not P.looser(g("X", "block", owner="a"), g("X", "block", owner="b"), t)
    assert P.looser(g("X", "block"), g("X", "off"), t) and not P.looser(g("X", "off"), g("X", "block"), t)
