"""3.3.1 group Y (final review F-07): block-new on PR-01 or PR-07 needs backlog_blocks_from, as the
90-day cap: their scope backlog (files outside the scan) has no baseline to end it."""
from datetime import date, timedelta

import pytest
import yaml

from harnesslib import policy as P

TODAY = date(2026, 12, 16)


@pytest.mark.parametrize("cid", ["PR-01", "PR-07"])
def test_block_new_without_a_date_is_refused_with_the_line_to_write(cid):
    why = P.gate_problem(P.parse_mode(cid, {"mode": "block-new"}), TODAY)
    assert why and "backlog_blocks_from" in why
    assert f"`{cid}: {{ mode: block-new, backlog_blocks_from: {(TODAY + timedelta(days=P.MAX_WARN_DAYS)).isoformat()} }}`" in why


@pytest.mark.parametrize("cid", ["PR-01", "PR-07"])
@pytest.mark.parametrize("mode", [{"mode": "block"}, {"mode": "block-new", "backlog_blocks_from": "2027-01-15"},
                                  {"mode": "block-new", "backlog_blocks_from": "2026-01-01"}])
def test_block_or_a_dated_block_new_is_allowed(cid, mode):
    assert P.gate_problem(P.parse_mode(cid, mode), TODAY) == ""


@pytest.mark.parametrize("cid", ["PR-03", "PR-05", "WF-02", "PR-06-SEC"])
def test_other_new_always_blocks_checks_keep_block_new_without_a_date(cid):
    assert P.gate_problem(P.parse_mode(cid, {"mode": "block-new"}), TODAY) == ""


def test_the_shipped_rollout_files_still_load():
    from pathlib import Path
    h = Path(__file__).resolve().parents[1]
    for f in (h / "config" / "rollout.yml", h / "templates" / "settings" / "rollout.yml"):
        for cid in ("PR-01", "PR-07"):
            g = P.parse_mode(cid, (yaml.safe_load(f.read_text())["gates"])[cid])
            assert g.kind != "block-new" or g.backlog_blocks_from, f


def test_the_rollout_file_is_refused_at_load(tmp_path):
    f = tmp_path / "rollout.yml"
    f.write_text(yaml.safe_dump({"version": 1, "default": "block", "gates": {"PR-01": {"mode": "block-new", "owner": "x"}}}))
    with pytest.raises(P.PolicyError, match="PR-01: asks block-new without backlog_blocks_from"):
        P.load_rollout(f)
