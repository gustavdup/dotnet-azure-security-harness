"""4.0.0 beta.4 review round 8 (SEC8-1): an agent's code scanning step names its languages.

SEC8-1: CodeQL reads an empty `languages` input as not set and detects the repo's languages itself. An
added or changed init step must therefore set `languages` to a value that is not empty (any input of an
added step: empty is refused, and a `need:` key must be set and not empty). The hostile forms (an anchor
and alias, a block scalar, a flow mapping, a reusable workflow's input) are each tried against the workflow
allowlist (agentworkflows). The guard rule on the agent-added scan entry and EST-07's run-time rule
(SEC8-1 run time, SEC8-2) retired with agent-added.yml in 4.0.0-beta.7: a scan job an agent adds has no hold.
Every synthetic repo, language id and pin here is made up for the test."""
from __future__ import annotations

import yaml
import pytest

from harnesslib import agentworkflows as AW

from test_400_wf_additive import NEW, REL, judge, trees  # noqa: E402 - helpers only

EMPTY_FORMS = ["''", "' '", '""', "|-", ">-"]
HONEST = "${{ matrix.language }}"


# ---------------------------------------------------------------- SEC8-1: the workflow allowlist (agentworkflows)


def _aw(tmp_path, head_text):
    b, _h, _c = trees(tmp_path, {}, {REL: head_text})
    return AW.problems(None, head_text, REL, (REL,), b)


@pytest.mark.parametrize("form", EMPTY_FORMS)
def test_the_allowlist_refuses_an_empty_input_and_an_empty_need(tmp_path, form):
    head = NEW.replace("languages: ${{ matrix.language }}", f"languages: {form}")
    assert yaml.safe_load(head)["jobs"]["analyze"]["steps"][1]["with"]["languages"].strip() == ""
    out = " ".join(_aw(tmp_path, head))
    assert "input languages is empty" in out and "needs with: languages" in out, out


def test_the_allowlist_refuses_an_empty_value_for_any_input(tmp_path):
    head = NEW.replace("queries: security-extended", "queries: ''")
    assert "input queries is empty" in " ".join(_aw(tmp_path, head))
    head = NEW.replace("queries: security-extended", "queries: ' , '")
    assert "input queries is an empty list" in " ".join(_aw(tmp_path / "2", head))


def test_the_allowlist_still_passes_the_honest_scan(tmp_path):
    assert _aw(tmp_path, NEW) == []


@pytest.mark.parametrize("form", EMPTY_FORMS)
def test_the_full_judge_refuses_an_empty_languages(tmp_path, form):
    head = NEW.replace("languages: ${{ matrix.language }}", f"languages: {form}")
    v = judge(tmp_path, head)
    assert not v.ok and "languages" in " ".join(v.details), v


def test_an_existing_list_input_may_not_become_empty_and_whitespace_alone_adds_nothing(tmp_path):
    base = NEW.replace("languages: ${{ matrix.language }}", "languages: ruby")
    b, _h, _c = trees(tmp_path, {REL: base}, {})
    out = AW.problems(base, base.replace("languages: ruby", "languages: 'ruby '"), REL, (REL,), b)
    assert not any("empty" in p for p in out), out
    out = AW.problems(base, base.replace("languages: ruby", "languages: ''"), REL, (REL,), b)
    assert out, out


# ---------------------------------------------------------------- SEC8-1 hostile sweep: other YAML spellings


def test_hostile_anchor_and_alias(tmp_path):
    head = NEW.replace("languages: ${{ matrix.language }}", "languages: &e ''") \
              .replace("queries: security-extended", "queries: *e")
    out = " ".join(_aw(tmp_path / "aw", head))
    assert "an anchor, alias or tag" in out, out    # the allowlist reads no anchor at all


def test_hostile_flow_mapping(tmp_path):
    head = NEW.replace("        with:\n          languages: ${{ matrix.language }}\n          build-mode: none\n"
                       "          queries: security-extended\n",
                       "        with: {languages: '', build-mode: none, queries: security-extended}\n")
    assert head != NEW
    assert "input languages is empty" in " ".join(_aw(tmp_path / "aw", head))


def test_hostile_block_scalar(tmp_path):
    for form in ("|-", ">", "|+"):
        head = NEW.replace("languages: ${{ matrix.language }}", f"languages: {form}")
        assert yaml.safe_load(head)["jobs"]["analyze"]["steps"][1]["with"]["languages"].strip() == ""
        assert "input languages is empty" in " ".join(_aw(tmp_path / form.replace("|", "p").replace(">", "g"), head))


def test_hostile_reusable_workflow_input(tmp_path):
    head = NEW.replace("languages: ${{ matrix.language }}", "languages: ${{ inputs.languages }}")
    assert any("expression" in p for p in _aw(tmp_path / "aw", head))
