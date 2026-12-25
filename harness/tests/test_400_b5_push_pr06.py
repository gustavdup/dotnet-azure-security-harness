"""beta.5 release suite (T2 full-clean, hostile-finding-comment): PR-06 and PR-06-SEC on a run with no base
commit (a push to the default or a listed branch). _removed_tests returned a set for "kept" there while
cmd_parse_trx reads kept.items() (#325), so every push run whose tests ran recorded ERROR harness_error
(AttributeError) for both checks."""
from __future__ import annotations

import argparse

from test_331_A2_scope import _result, _trx, repo  # noqa: F401 - the fixture

from harnesslib import __main__ as M


def _parse(tmp_path, projects: str, check: str):
    M.cmd_parse_trx(argparse.Namespace(glob=[str(tmp_path / "trx" / projects / "*.trx")], expect=None,
                                       projects=projects, check=check))
    return _result(tmp_path, check)


def test_removed_tests_on_a_push_is_empty_with_a_mapping(repo, monkeypatch):  # noqa: F811
    monkeypatch.delenv("HARNESS_BASE_REF")
    for kind in ("unit", "security"):
        gone, tests, kept = M._removed_tests(kind)
        assert (gone, tests, kept) == ([], [], {}) and isinstance(kept, dict)


def test_pr06_and_pr06_sec_pass_on_a_push_with_test_results(repo, tmp_path, monkeypatch):  # noqa: F811
    monkeypatch.delenv("HARNESS_BASE_REF")
    _trx(tmp_path / "trx/unit/App.Tests.trx", "App.Tests", ["MathTests.adds"])
    _trx(tmp_path / "trx/security/App.SecurityTests.trx", "App.SecurityTests",
         ["LoginTests.anonymous_call_is_rejected", "LoginTests.tenant_A_cannot_read_tenant_B(x: 1)",
          "LoginTests.config_has_no_template_secret"])
    unit = _parse(tmp_path, "unit", "PR-06")
    assert (unit.status, unit.reason) == ("PASS", "ok"), unit.detail
    sec = _parse(tmp_path, "security", "PR-06-SEC")
    assert (sec.status, sec.reason) == ("PASS", "ok"), sec.detail
