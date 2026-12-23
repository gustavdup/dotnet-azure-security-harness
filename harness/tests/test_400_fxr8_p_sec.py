"""4.0.0 beta.4 review round 8 (SEC8-1, SEC8-2): an agent-added code scanning job names its languages.

SEC8-1: CodeQL reads an empty `languages` input as not set and detects the repo's languages itself. An
added or changed init step must therefore set `languages` to a value that is not empty (any input of an
added step: empty is refused, and a `need:` key must be set and not empty), the guard reads a missing,
empty or blank value as a scan of a language nobody can name (refused: not exactly
${{ matrix.language }}, and no entry can match it), and at run time EST-07 holds nothing while any
workflow of the checkout has such a scan. The hostile forms (an anchor and alias, a block scalar, a flow
mapping, a reusable workflow's input) are each tried.
SEC8-2: CodeQL language aliases (javascript, typescript, javascript-typescript; c, cpp, c-cpp; java,
kotlin, java-kotlin; csharp, c#) are compared as one extractor.
Every synthetic repo, language id and pin here is made up for the test."""
from __future__ import annotations

import yaml
import pytest

from harnesslib import agentadded as AA
from harnesslib import agentworkflows as AW
from harnesslib import paths

from test_400_fxr7_n_sec import (  # noqa: E402 - helpers only, no test functions
    BASE_REG, D56, OTHER, REG, SCAN_BASE, TODAY, WF, job, problems, refused, scan_entry, wf, write)
from test_400_wf_additive import NEW, REL, judge, trees  # noqa: E402 - helpers only

EMPTY_FORMS = ["''", "' '", '""', "|-", ">-"]
HONEST = "${{ matrix.language }}"


def _lang_reasons(fails) -> str:
    return " ".join(d for _r, d in fails)


# ---------------------------------------------------------------- SEC8-1: reading a languages value


@pytest.mark.parametrize("value", [None, "", " ", ",", " , ", "${{ inputs.languages }}", "${{ matrix.language }}x",
                                   True, ["ruby"], {"a": 1}])
def test_a_languages_value_nobody_can_name_is_unresolved(value):
    assert AA._resolve(value, {"language": ["lang-n"]}) == [AA.UNRESOLVED]   # noqa: SLF001


def test_matrix_values_that_are_empty_are_unresolved():
    assert AA._resolve(HONEST, {"language": ["lang-n", ""]}) == ["lang-n", AA.UNRESOLVED]   # noqa: SLF001
    assert AA._resolve(HONEST, {"language": []}) == [AA.UNRESOLVED]   # noqa: SLF001
    assert AA._resolve(HONEST, {}) == [AA.UNRESOLVED]   # noqa: SLF001
    assert AA._resolve("lang-a, lang-b", {}) == ["lang-a", "lang-b"]   # noqa: SLF001


@pytest.mark.parametrize("form", EMPTY_FORMS)
def test_an_init_step_with_an_empty_languages_is_a_scan(form):
    text = wf(job("more", "lang-n", form))
    assert yaml.safe_load(text)["jobs"]["more"]["steps"][0]["with"]["languages"].strip() == ""
    assert AA.scans_of(text, WF) == {(WF, AA.UNRESOLVED)}
    no_key = text.replace(f"          languages: {form}\n", "          build-mode: none\n")
    assert AA.scans_of(no_key, WF) == {(WF, AA.UNRESOLVED)}


# ---------------------------------------------------------------- SEC8-1: the guard (agentadded rule)


@pytest.mark.parametrize("form", EMPTY_FORMS)
@pytest.mark.parametrize("shape", ["botpr", "guard"])
def test_one_job_with_an_empty_languages_is_refused_with_or_without_an_entry(tmp_path, form, shape):
    head = SCAN_BASE[WF] + job("more", "lang-n", form)
    fails = problems(tmp_path, {WF: head}, base=SCAN_BASE, shape=shape)
    assert refused(fails) and "exactly ${{ matrix.language }}" in _lang_reasons(fails), fails
    assert any("<unresolved>" in d and "without an entry" in d for _r, d in fails), fails
    fails = problems(tmp_path / "2", {WF: head, REG: scan_entry("lang-n")}, base=SCAN_BASE, shape=shape)
    assert refused(fails), fails


@pytest.mark.parametrize("form", EMPTY_FORMS)
def test_an_honest_job_plus_a_second_job_with_an_empty_languages_is_refused(tmp_path, form):
    head = SCAN_BASE[WF] + job("more", "lang-n", HONEST) + job("again", "lang-n", form)
    fails = problems(tmp_path, {WF: head, REG: scan_entry("lang-n")}, base=SCAN_BASE)
    assert any("job again: init languages must be exactly" in d for _r, d in fails), fails


def test_an_existing_job_changed_to_an_empty_languages_is_refused(tmp_path):
    head = SCAN_BASE[WF].replace("languages: " + HONEST, "languages: ''")
    fails = problems(tmp_path, {WF: head}, base=SCAN_BASE)
    assert any("job scan: init languages must be exactly" in d for _r, d in fails), fails


def test_the_honest_job_still_gets_its_window(tmp_path):
    head = SCAN_BASE[WF] + job("more", "lang-n", HONEST)
    assert problems(tmp_path, {WF: head, REG: scan_entry("lang-n")}, base=SCAN_BASE) == []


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
    v = judge(tmp_path, head, window=False)
    assert not v.ok and "languages" in " ".join(v.details), v


def test_an_existing_list_input_may_not_become_empty_and_whitespace_alone_adds_nothing(tmp_path):
    base = NEW.replace("languages: ${{ matrix.language }}", "languages: ruby")
    b, _h, _c = trees(tmp_path, {REL: base}, {})
    out = AW.problems(base, base.replace("languages: ruby", "languages: 'ruby '"), REL, (REL,), b)
    assert not any("empty" in p for p in out), out
    out = AW.problems(base, base.replace("languages: ruby", "languages: ''"), REL, (REL,), b)
    assert out, out


# ---------------------------------------------------------------- SEC8-1 hostile sweep: other YAML spellings


ANCHOR = SCAN_BASE[WF] + job("more", "lang-n", "&e ''") + job("again", "lang-n", "*e")
FLOW = SCAN_BASE[WF] + job("more", "lang-n", HONEST).replace(
    f"        with:\n          languages: {HONEST}\n", "        with: {languages: '', build-mode: none}\n")
REUSE_CALLER = SCAN_BASE[WF] + """  more:
    uses: ./.github/workflows/scan-called.yml
    with:
      languages: ''
"""
REUSE_CALLED = ("name: called\non:\n  workflow_call:\n    inputs:\n      languages:\n        type: string\njobs:\n"
                + job("called", "lang-n", "${{ inputs.languages }}"))


def test_hostile_anchor_and_alias(tmp_path):
    doc = yaml.safe_load(ANCHOR)
    assert doc["jobs"]["again"]["steps"][0]["with"]["languages"] == ""
    fails = problems(tmp_path, {WF: ANCHOR, REG: scan_entry("lang-n")}, base=SCAN_BASE)
    assert any("job again: init languages must be exactly" in d for _r, d in fails), fails
    assert any("job more: init languages must be exactly" in d for _r, d in fails), fails
    head = NEW.replace("languages: ${{ matrix.language }}", "languages: &e ''") \
              .replace("queries: security-extended", "queries: *e")
    out = " ".join(_aw(tmp_path / "aw", head))
    assert "an anchor, alias or tag" in out, out    # the allowlist reads no anchor at all


def test_hostile_flow_mapping(tmp_path):
    assert yaml.safe_load(FLOW)["jobs"]["more"]["steps"][0]["with"] == {"languages": "", "build-mode": "none"}
    assert (WF, AA.UNRESOLVED) in AA.scans_of(FLOW, WF)
    fails = problems(tmp_path, {WF: FLOW, REG: scan_entry("lang-n")}, base=SCAN_BASE)
    assert any("job more: init languages must be exactly" in d for _r, d in fails), fails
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
    called = ".github/workflows/scan-called.yml"
    # the caller passes '' through a reusable workflow's input: a job may not call a workflow, and the
    # called workflow's init reads an expression other than ${{ matrix.language }}
    out = " ".join(AW.problems(SCAN_BASE[WF], REUSE_CALLER, WF, (WF,), None))
    assert "job more calls a reusable workflow" in out, out
    assert AA.scans_of(REUSE_CALLED, called) == {(called, AA.UNRESOLVED)}
    fails = problems(tmp_path, {called: REUSE_CALLED}, base=SCAN_BASE)
    assert any("init languages must be exactly" in d for _r, d in fails), fails
    head = NEW.replace("languages: ${{ matrix.language }}", "languages: ${{ inputs.languages }}")
    assert any("expression" in p for p in _aw(tmp_path / "aw", head))


# ---------------------------------------------------------------- SEC8-1 at run time: EST-07 holds nothing


def test_est07_holds_nothing_while_a_scan_names_no_language(tmp_path):
    aa = AA.parse(yaml.safe_load(scan_entry("lang-n")))
    write(tmp_path, {WF: wf(job("more", "lang-n", HONEST)), OTHER: wf(job("own", "lang-p", HONEST))})
    assert AA.unshared_scans(aa, tmp_path).scan_until(f"{WF}:more", f"{WF}:more/language:lang-n", TODAY) == D56
    # the same workflow gains a job with languages '' (n5): its alerts carry /language:lang-n
    write(tmp_path, {WF: wf(job("more", "lang-n", HONEST), job("again", "lang-n", "''"))})
    held = AA.unshared_scans(aa, tmp_path)
    assert held.of("scans") == []
    assert held.scan_until(f"{WF}:again", f"{WF}:again/language:lang-n", TODAY) is None
    # another workflow with no languages key at all
    write(tmp_path, {WF: wf(job("more", "lang-n", HONEST)),
                     OTHER: wf(job("own", "lang-p", HONEST)).replace(f"          languages: {HONEST}\n", "          build-mode: none\n")})
    assert AA.unshared_scans(aa, tmp_path).of("scans") == []
    # a workflow that does not read
    write(tmp_path, {OTHER: "jobs: [\n"})
    assert AA.unshared_scans(aa, tmp_path).of("scans") == []


def test_est07_keeps_other_entry_kinds_when_it_holds_no_scan(tmp_path):
    text = BASE_REG.replace("rules:\n", f"rules:\n  - {{ check: PR-02-HX, rule: harness-made-up-x, added: {TODAY}, "
                                        f"backlog_blocks_from: {D56} }}\n") + scan_entry("lang-n").split("scans:\n", 1)[1]
    aa = AA.parse(yaml.safe_load(text))
    write(tmp_path, {WF: wf(job("again", "lang-n", "''"))})
    held = AA.unshared_scans(aa, tmp_path)
    assert held.of("scans") == [] and len(held.of("rules")) == 1


# ---------------------------------------------------------------- SEC8-2: aliases are one extractor


def test_canon_maps_aliases_to_one_id():
    assert {AA.canon(x) for x in ("javascript", "typescript", "javascript-typescript")} == {"javascript-typescript"}
    assert {AA.canon(x) for x in ("c", "cpp", "c-cpp")} == {"c-cpp"}
    assert {AA.canon(x) for x in ("java", "kotlin", "java-kotlin")} == {"java-kotlin"}
    assert {AA.canon(x) for x in ("csharp", "c#", "CSharp")} == {"csharp"}
    assert AA.canon("lang-n") == "lang-n"


@pytest.mark.parametrize("base_lang,new_lang", [("javascript", "typescript"), ("javascript", "javascript-typescript"),
                                                ("typescript", "javascript"), ("java", "kotlin"), ("c", "c-cpp")])
def test_a_job_for_an_alias_of_a_scanned_language_is_refused(tmp_path, base_lang, new_lang):
    base = dict(SCAN_BASE, **{WF: wf(job("scan", base_lang, HONEST))})
    head = base[WF] + job("more", new_lang, HONEST)
    fails = problems(tmp_path, {WF: head, REG: scan_entry(new_lang)}, base=base)
    assert any(f"scans {new_lang}, which a base workflow already scans" in d for _r, d in fails), fails


def test_est07_cuts_an_alias_another_job_scans(tmp_path):
    aa = AA.parse(yaml.safe_load(scan_entry("typescript")))
    write(tmp_path, {WF: wf(job("ts", "typescript", HONEST)), OTHER: wf(job("own", "lang-p", HONEST))})
    assert AA.unshared_scans(aa, tmp_path).scan_until(f"{WF}:ts", f"{WF}:ts/language:typescript", TODAY) == D56
    write(tmp_path, {OTHER: wf(job("own", "javascript", HONEST))})          # another workflow, another alias
    assert AA.unshared_scans(aa, tmp_path).of("scans") == []
    write(tmp_path, {OTHER: wf(job("own", "lang-p", HONEST)),                # the same workflow, another alias
                     WF: wf(job("ts", "typescript", HONEST), job("js", "javascript-typescript", HONEST))})
    assert AA.unshared_scans(aa, tmp_path).of("scans") == []


def test_the_real_tree_still_holds_the_shipped_scan():
    """The run-time fail-safe (hold nothing) does not fire on the harness's own workflows."""
    from test_400_fxr7_n_sec import ROOT
    assert not AA._unreadable_workflows(ROOT / ".github" / "workflows")   # noqa: SLF001
    assert not any(x == AA.UNRESOLVED for _w, x in AA.base_scans([ROOT]))
    shipped = AA.load_central(paths.central_config()).of("scans")
    assert shipped and AA.unshared_scans(AA.load_central(paths.central_config()), ROOT).of("scans") == shipped
