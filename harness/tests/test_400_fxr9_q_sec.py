"""4.0.0 beta.4 review round 9 (SEC9-1): list inputs of an agent's code scanning step.

SEC9-1: a list input of an allowed action (codeql init `languages`, `queries`) is read the way the action
splits it: commas only, each part trimmed. A value holding white space (`a b`, one per line), an empty
part (`a,`, `,a`, ` ,a`) or a repeated value is refused, on a new step and on an existing step, whatever
the change gains: an existing scan step may only gain well-formed values. (SEC9-2 to SEC9-4 were rules of
the agent-added scan hold, retired in 4.0.0-beta.7: a scan job an agent adds has no hold.)
Every synthetic repo, language id and pin here is made up for the test."""
from __future__ import annotations

from pathlib import Path

import pytest

from harnesslib import agentworkflows as AW

from test_400_wf_additive import NEW, REL, judge, trees  # noqa: E402 - helpers only

HARNESS = Path(__file__).resolve().parents[1]
HONEST = "${{ matrix.language }}"
SHIPPED = "queries: security-extended"
BAD_FORMS = {
    "space": "queries: security-extended security-and-quality",
    "trailing comma": "queries: 'security-extended,'",
    "leading comma": "queries: ', security-extended'",
    "blank then comma": "queries: ' ,security-extended'",
    "one per line": "queries: |\n            security-extended\n            security-and-quality",
    "newline separated": "queries: \"security-extended\\nsecurity-and-quality\"",
    "doubled comma": "queries: 'security-extended,,security-and-quality'",
    "repeated": "queries: security-extended,security-extended",
    "next line char": "queries: \"security-extended\\N\"",
    "file separator char": "queries: \"security-extended\\x1c\"",
}
GOOD = "queries: security-extended, security-and-quality"


# ---------------------------------------------------------------- SEC9-1: the parser


@pytest.mark.parametrize("text,values", [("a", ["a"]), ("a,b", ["a", "b"]), (" a , b ", ["a", "b"]),
                                         ("a,\nb\n", ["a", "b"])])
def test_list_values_reads_as_the_action_does(text, values):
    assert AW.list_values(text) == (values, "")


@pytest.mark.parametrize("text,why", [("a b", "white space"), ("a\nb", "white space"), ("a,", "empty value"),
                                      (",a", "empty value"), (" ,a", "empty value"), ("a,,b", "empty value"),
                                      ("a,a", "twice"), (" , ", "empty list"), ("", "empty list"),
                                      ("\ufeffa", "U+FEFF"), ("a\x85", "U+0085"), ("a\x1c", "U+001C"),
                                      ("a\u00a0", "U+00A0")])
def test_list_values_refuses_what_the_action_would_misread(text, why):
    values, problem = AW.list_values(text)
    assert values == [] and why in problem, problem


# ---------------------------------------------------------------- SEC9-1: an existing scan step


def _existing(tmp_path, after_queries):
    b, _h, _c = trees(tmp_path, {REL: NEW}, {})
    head = NEW.replace(SHIPPED, after_queries)
    assert head != NEW
    return AW.problems(NEW, head, REL, (REL,), b)


@pytest.mark.parametrize("name", sorted(BAD_FORMS))
def test_an_existing_scan_step_may_not_gain_a_malformed_list(tmp_path, name):
    out = _existing(tmp_path, BAD_FORMS[name])
    assert any(".with.queries:" in p for p in out), out


def test_an_existing_scan_step_may_gain_a_well_formed_value(tmp_path):
    assert _existing(tmp_path, GOOD) == []
    assert _existing(tmp_path / "2", "queries: security-and-quality,security-extended") == []


def test_a_change_that_gains_nothing_is_refused_without_calling_it_empty(tmp_path):
    out = _existing(tmp_path, "queries: ' security-extended '")
    assert any("gains no value" in p for p in out) and not any("empty" in p for p in out), out


@pytest.mark.parametrize("name", ["space", "trailing comma", "blank then comma", "newline separated",
                                  "next line char"])
@pytest.mark.parametrize("category", ["harness-fix", "new-gate"])
def test_the_full_judge_refuses_a_malformed_list_on_the_shipped_step(tmp_path, name, category):
    v = judge(tmp_path, NEW.replace(SHIPPED, BAD_FORMS[name]), before=NEW, category=category)
    assert not v.ok and "queries" in " ".join(v.details), v
    assert judge(tmp_path / "ok", NEW.replace(SHIPPED, GOOD), before=NEW, category=category).ok


# ---------------------------------------------------------------- SEC9-1: a new scan step


@pytest.mark.parametrize("name", sorted(BAD_FORMS))
def test_a_new_scan_step_may_not_set_a_malformed_list(tmp_path, name):
    head = NEW.replace(SHIPPED, BAD_FORMS[name])
    b, _h, _c = trees(tmp_path, {}, {REL: head})
    out = AW.problems(None, head, REL, (REL,), b)
    assert any("input queries" in p for p in out), out


@pytest.mark.parametrize("name", ["space", "blank then comma"])
def test_the_full_judge_refuses_a_malformed_list_in_a_new_workflow(tmp_path, name):
    v = judge(tmp_path, NEW.replace(SHIPPED, BAD_FORMS[name]))
    assert not v.ok and "queries" in " ".join(v.details), v
    assert judge(tmp_path / "ok", NEW.replace(SHIPPED, GOOD)).ok
