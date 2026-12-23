"""Unit tests for harness/azure/lib/paging_levels.py: the helpers and error branches on small inputs.

test_340_paging_levels.py tests the module mostly through the CLI on the shipped alert-routes.yml. These
tests call the functions directly with inline YAML and tmp_path files, so they do not depend on the
content of harness/config/alert-routes.yml.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "harness" / "azure" / "lib"))

import paging_levels as PL  # noqa: E402

GROUPS = {"call": "ag-h-page", "text": "ag-h-page-text", "notify": "ag-h-notify"}


def _id(group: str) -> str:
    return f"/subscriptions/x/resourceGroups/grp/providers/microsoft.insights/actionGroups/{group}"


def _sqr(name, *groups):
    return {"name": name, "actions": {"actionGroups": [_id(g) for g in groups]}}


def _actlog(name, *groups):
    return {"name": name, "actions": {"actionGroups": [{"actionGroupId": _id(g)} for g in groups]}}


def _metric(name, *groups):
    return {"name": name, "actions": [{"actionGroupId": _id(g)} for g in groups]}


def _valid_routes() -> str:
    """A routes file with every REQUIRED item in wake_up: W-3 at text, the rest at call."""
    lines = ["version: 1", "wake_up:"]
    for i in sorted(PL.REQUIRED):
        lines += [f"  - id: {i}", f"    level: {'text' if i == 'W-3' else 'call'}"]
    lines += ["not_wake_up:", "  - { id: N-4, level: notify }"]
    return "\n".join(lines) + "\n"


@pytest.fixture
def routes(tmp_path):
    f = tmp_path / "alert-routes.yml"
    f.write_text(_valid_routes(), encoding="utf-8")
    return f


# ------------------------------------------------------------------------------------------ rule_item


def test_rule_item_ignores_case_of_name_and_stem():
    assert PL.rule_item("ALERT-H-W1-Privileged-Role-Added", "H") == "W-1"
    assert PL.rule_item("alert-h-w1-privileged-role-added", "H") == "W-1"


def test_rule_item_matches_a_prefix_suffix():
    assert PL.rule_item("alert-h-w5-site-down-shop", "h") == "W-5"
    assert PL.rule_item("alert-h-n3-exposed-api", "h") == "N-3"
    assert PL.rule_item("alert-h-w5-site-down-", "h") == "W-5"


@pytest.mark.parametrize("name", [
    "alert-other-w1-privileged-role-added",   # another stem
    "alert-h-unknown-rule",                   # unknown suffix
    "alert-h-w1-privileged-role-added-x",     # exact suffix with extra text
    "x-alert-h-w1-privileged-role-added",     # not at the start
    "alert-h-",                               # no suffix
    "",
])
def test_rule_item_no_match_gives_none(name):
    assert PL.rule_item(name, "h") is None


# ------------------------------------------------------------------------------------------ _groups_of


@pytest.mark.parametrize("make", [_sqr, _actlog, _metric], ids=["sqr", "actlog", "metric"])
def test_groups_of_reads_each_az_shape(make):
    assert PL._groups_of(make("r", "ag-h-page")) == ["ag-h-page"]


@pytest.mark.parametrize("make", [_sqr, _actlog, _metric], ids=["sqr", "actlog", "metric"])
def test_groups_of_reads_the_rule_under_properties(make):
    rule = make("r", "ag-h-notify")
    assert PL._groups_of({"name": "r", "properties": {"actions": rule["actions"]}}) == ["ag-h-notify"]


def test_groups_of_lowercases_dedups_sorts_and_drops_a_trailing_slash():
    rule = {"actions": {"actionGroups": [_id("AG-H-Page") + "/", _id("ag-h-page"), _id("ag-h-notify")]}}
    assert PL._groups_of(rule) == ["ag-h-notify", "ag-h-page"]


@pytest.mark.parametrize("rule", [
    {"name": "r"},
    {"name": "r", "actions": None},
    {"name": "r", "actions": {}},
    {"name": "r", "actions": []},
    {"name": "r", "actions": {"actionGroups": ["", None, 5]}},
    {"name": "r", "actions": [{"actionGroupId": ""}, "not-a-dict"]},
])
def test_groups_of_without_groups_is_empty(rule):
    assert PL._groups_of(rule) == []


# ------------------------------------------------------------------------------------------ deployed


def test_deployed_a_rule_with_no_group_is_none_and_not_ok():
    rows = PL.deployed([_sqr("alert-h-w1-privileged-role-added")], "h", GROUPS, {"W-1": "call"})
    assert rows == [("alert-h-w1-privileged-role-added", "W-1", "call", "none", False)]


def test_deployed_a_rule_with_two_groups_lists_both_and_is_not_ok():
    rows = PL.deployed([_sqr("alert-h-w1-privileged-role-added", "ag-h-page", "ag-h-notify")], "h", GROUPS,
                       {"W-1": "call"})
    # groups are sorted by name: ag-h-notify before ag-h-page
    assert rows == [("alert-h-w1-privileged-role-added", "W-1", "call", "notify,call", False)]


def test_deployed_an_unknown_group_shows_its_raw_name():
    rows = PL.deployed([_metric("alert-h-w1-privileged-role-added", "ag-somewhere-else")], "h", GROUPS,
                       {"W-1": "call"})
    assert rows == [("alert-h-w1-privileged-role-added", "W-1", "call", "ag-somewhere-else", False)]


def test_deployed_a_required_item_at_notify_is_listed_as_ok():
    rows = PL.deployed([_sqr("alert-h-w1-privileged-role-added", "ag-h-notify")], "h", GROUPS, {})
    assert "W-1" in PL.REQUIRED
    assert rows == [("alert-h-w1-privileged-role-added", "W-1", "notify", "notify", True)]


def test_deployed_leaves_out_a_non_required_notify_rule():
    assert "N-4" not in PL.REQUIRED
    assert PL.deployed([_sqr("alert-h-n4-user-or-guest-added", "ag-h-notify")], "h", GROUPS, {}) == []


def test_deployed_shows_a_non_required_item_moved_to_wake_up():
    rows = PL.deployed([_sqr("alert-h-n4-user-or-guest-added", "ag-h-notify")], "h", GROUPS, {"N-4": "text"})
    assert rows == [("alert-h-n4-user-or-guest-added", "N-4", "text", "notify", False)]


def test_deployed_skips_a_rule_without_a_name_or_of_another_install():
    rules = [{"actions": {"actionGroups": [_id("ag-h-page")]}},
             {"name": None, "actions": {"actionGroups": [_id("ag-h-page")]}},
             _sqr("alert-other-w1-privileged-role-added", "ag-h-page")]
    assert PL.deployed(rules, "h", GROUPS, {"W-1": "call"}) == []


def test_deployed_rows_are_sorted():
    rules = [_sqr("alert-h-w3-app-changed-outside-pipeline", "ag-h-page-text"),
             _sqr("alert-h-w1-privileged-role-added", "ag-h-page"),
             _actlog("alert-h-w2-app-credential-added", "ag-h-page")]
    rows = PL.deployed(rules, "h", GROUPS, {"W-1": "call", "W-2": "call", "W-3": "text"})
    assert [r[0] for r in rows] == sorted(r["name"] for r in rules)
    assert all(r[4] for r in rows)


def test_deployed_text_and_call_on_one_group_count_as_call():
    groups = {"call": "ag-h-page", "text": "AG-H-Page", "notify": "ag-h-notify"}
    rows = PL.deployed([_sqr("alert-h-w3-app-changed-outside-pipeline", "ag-h-page")], "h", groups, {"W-3": "call"})
    assert rows == [("alert-h-w3-app-changed-outside-pipeline", "W-3", "call", "call", True)]


# ------------------------------------------------------------------------------------------ _scalar and _flow


@pytest.mark.parametrize("raw,want", [
    ('"a\\"b"', 'a"b'),                 # double quotes with an escape
    ('"call"   # changed', "call"),     # a comment after a double-quoted value
    ("'it''s'", "it's"),               # single quotes with ''
    ("'text' # changed", "text"),       # a comment after a single-quoted value
    ("call   # a comment", "call"),     # a comment after a plain value
    ("a#b", "a#b"),                     # no space before #: not a comment
    ("  plain  ", "plain"),
    ('""', ""),
    ("", ""),
])
def test_scalar(raw, want):
    assert PL._scalar(raw) == want


def test_flow_reads_pairs_and_keeps_a_quoted_comma():
    assert PL._flow('{ id: N-2, name: "a, level: text, b", level: notify }') == \
        {"id": "N-2", "name": "a, level: text, b", "level": "notify"}
    assert PL._flow("{id: N-1, name: 'x, y'}") == {"id": "N-1", "name": "x, y"}


@pytest.mark.parametrize("body", ["{}", "{ }", "", "   "])
def test_flow_empty_body_is_empty(body):
    assert PL._flow(body) == {}


# ------------------------------------------------------------------------------------------ parse


def test_parse_skips_comments_blank_lines_and_other_lists():
    text = """# a comment
version: 1

wake_up:
  # a comment inside the list
  - id: W-1   # a trailing comment
    level: call

  - { id: W-3, level: text }   # a one-line entry
other:
  - id: X-1
    level: call
not_wake_up:
  - { id: N-1, name: x }
  - name: no id here
"""
    assert PL.parse(text) == {
        "wake_up": [{"id": "W-1", "level": "call"}, {"id": "W-3", "level": "text"}],
        "not_wake_up": [{"id": "N-1", "level": None}, {"id": None, "level": None}],
    }


def test_parse_an_absent_list_is_absent():
    doc = PL.parse("wake_up:\n  - id: W-1\n    level: call\n")
    assert doc == {"wake_up": [{"id": "W-1", "level": "call"}]}
    assert "not_wake_up" not in doc
    assert PL.parse("") == {}


def test_parse_ignores_a_nested_key_deeper_than_the_entry():
    text = "wake_up:\n  - id: W-1\n    extra:\n      level: text\n    level: call\n"
    assert PL.parse(text) == {"wake_up": [{"id": "W-1", "level": "call"}]}


# ------------------------------------------------------------------------------------------ problems


def test_problems_of_an_empty_doc():
    out = PL.problems({})
    assert out[0] == "alert-routes.yml: no wake_up list (the items that page)"
    assert out[1:] == [f"alert-routes.yml: {i} is missing (its Azure rule would quietly notify). "
                       "Add it to wake_up (level call or text) or to not_wake_up" for i in sorted(PL.REQUIRED)]


def test_problems_reports_an_entry_without_an_id():
    doc = PL.parse(_valid_routes() + "  - name: no id\n")
    assert PL.problems(doc) == ["alert-routes.yml not_wake_up: an entry without an id"]


def test_problems_accepts_notify_or_no_level_in_not_wake_up():
    doc = PL.parse(_valid_routes() + "  - id: N-5\n")
    assert {"id": "N-4", "level": "notify"} in doc["not_wake_up"]
    assert PL.problems(doc) == []


def test_problems_reports_an_id_twice_in_one_list():
    doc = PL.parse(_valid_routes().replace("not_wake_up:", "  - id: W-1\n    level: call\nnot_wake_up:"))
    assert PL.problems(doc) == ["alert-routes.yml: W-1 is listed twice (wake_up and wake_up)"]


# ------------------------------------------------------------------------------------------ levels


def test_levels_without_sms_turns_text_into_call():
    doc = {"wake_up": [{"id": "W-1", "level": "call"}, {"id": "W-3", "level": "text"}]}
    assert PL.levels(doc) == {"W-1": "call", "W-3": "text"}
    assert PL.levels(doc, sms=False) == {"W-1": "call", "W-3": "call"}
    assert PL.levels({}) == {}


# ------------------------------------------------------------------------------------------ main


@pytest.mark.parametrize("argv", [["--bogus"], ["--check", "--bogus"]])
def test_main_unknown_flag_prints_usage_and_returns_2(argv, capsys):
    assert PL.main(argv) == 2
    out = capsys.readouterr()
    assert "--deployed RULES.json" in out.err and out.out == ""


def test_main_without_a_mode_prints_usage_and_returns_2(routes, capsys):
    assert PL.main(["--routes", str(routes)]) == 2
    out = capsys.readouterr()
    assert "--deployed RULES.json" in out.err and out.out == ""


def test_main_missing_routes_file_returns_1(tmp_path, capsys):
    missing = tmp_path / "nope.yml"
    assert PL.main(["--routes", str(missing), "--check"]) == 1
    assert f"cannot read {missing}" in capsys.readouterr().err


def test_main_check_prints_problems_on_stdout(tmp_path, capsys):
    f = tmp_path / "alert-routes.yml"
    f.write_text("version: 1\n", encoding="utf-8")
    assert PL.main(["--routes", str(f), "--check"]) == 1
    out = capsys.readouterr()
    assert "no wake_up list" in out.out and out.err == ""


def test_main_json_prints_problems_on_stderr(tmp_path, capsys):
    f = tmp_path / "alert-routes.yml"
    f.write_text("version: 1\n", encoding="utf-8")
    assert PL.main(["--routes", str(f), "--json"]) == 1
    out = capsys.readouterr()
    assert "no wake_up list" in out.err and out.out == ""


def test_main_check_json_and_table_on_a_valid_file(routes, capsys):
    assert PL.main(["--routes", str(routes), "--check"]) == 0
    assert capsys.readouterr().out == ""
    assert PL.main(["--routes", str(routes), "--json", "--no-sms"]) == 0
    assert set(json.loads(capsys.readouterr().out).values()) == {"call"}
    assert PL.main(["--routes", str(routes), "--table", "--no-sms"]) == 0
    assert "W-3\ttext\tcall" in capsys.readouterr().out.splitlines()


def test_main_has(routes):
    assert PL.main(["--routes", str(routes), "--has", "text"]) == 0
    assert PL.main(["--routes", str(routes), "--has", "notify"]) == 1
    assert PL.main(["--routes", str(routes), "--has"]) == 1     # no value


def _deployed(routes, rules_file, *extra):
    return PL.main(["--routes", str(routes), "--deployed", str(rules_file), "h",
                    *(f"{k}={v}" for k, v in GROUPS.items()), *extra])


def test_main_deployed_missing_rules_file_returns_1(routes, tmp_path, capsys):
    assert _deployed(routes, tmp_path / "missing.json") == 1
    assert "cannot read" in capsys.readouterr().err


def test_main_deployed_invalid_json_returns_1(routes, tmp_path, capsys):
    f = tmp_path / "rules.json"
    f.write_text("[not json", encoding="utf-8")
    assert _deployed(routes, f) == 1
    assert f"cannot read {f}" in capsys.readouterr().err


@pytest.mark.parametrize("content", ["{}", '"text"', "", "[]"], ids=["object", "string", "empty", "list"])
def test_main_deployed_no_rules_returns_0(routes, tmp_path, capsys, content):
    f = tmp_path / "rules.json"
    f.write_text(content, encoding="utf-8")
    assert _deployed(routes, f) == 0
    assert capsys.readouterr().out == ""


def test_main_deployed_all_ok_returns_0_and_a_mismatch_returns_3(routes, tmp_path, capsys):
    f = tmp_path / "rules.json"
    f.write_text(json.dumps([_sqr("alert-h-w1-privileged-role-added", "ag-h-page"),
                             _metric("alert-h-w3-app-changed-outside-pipeline", "ag-h-page-text")]), encoding="utf-8")
    assert _deployed(routes, f) == 0
    assert capsys.readouterr().out.splitlines() == [
        "alert-h-w1-privileged-role-added\tW-1\tcall\tcall\tok",
        "alert-h-w3-app-changed-outside-pipeline\tW-3\ttext\ttext\tok",
    ]
    f.write_text(json.dumps([_sqr("alert-h-w1-privileged-role-added", "ag-h-notify")]), encoding="utf-8")
    assert _deployed(routes, f) == 3
    assert capsys.readouterr().out.splitlines() == ["alert-h-w1-privileged-role-added\tW-1\tcall\tnotify\tMISMATCH"]
