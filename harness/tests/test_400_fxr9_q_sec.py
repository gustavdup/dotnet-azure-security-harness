"""4.0.0 beta.4 review round 9 (SEC9-1 to SEC9-4): agent-added code scanning, list inputs and the hold.

SEC9-1: a list input of an allowed action (codeql init `languages`, `queries`) is read the way the action
splits it: commas only, each part trimmed. A value holding white space (`a b`, one per line), an empty
part (`a,`, `,a`, ` ,a`) or a repeated value is refused, on a new step and on an existing step, whatever
the change gains: an existing scan step may only gain well-formed values.
SEC9-2: two ids of one CodeQL extractor added in one change (one matrix, two jobs, two workflows) are
refused; the run-time rule would hold neither.
SEC9-3: when the run-time rule holds an entry (or a language of it) no more, EST-07 says why in a NOTICE
and the nightly and backlog report list the hold as suspended, with the reason.
SEC9-4: the run-time rule applies the guard's job shape to every code scanning job of a registered
workflow: a job of another shape holds nothing for that workflow.
Every synthetic repo, language id and pin here is made up for the test."""
from __future__ import annotations

from datetime import date, datetime, timezone
from pathlib import Path

import pytest
import yaml

from harnesslib import agentadded as AA
from harnesslib import agentworkflows as AW
from harnesslib.selfimprove import backlog_report, health

from test_400_b4_agent_added import _alert, _est07, reg  # noqa: E402 - helpers only
from test_400_fxr7_n_sec import (  # noqa: E402 - helpers only
    BASE_REG, D56, OTHER, SCAN_BASE, TODAY, WF, job, problems, refused, write)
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


# ---------------------------------------------------------------- SEC9-2: two aliases in one change

SECOND = ".github/workflows/scan-second.yml"


def _entry(rel, *langs):
    return f"  - {{ workflow: {rel}, languages: [{', '.join(langs)}], added: {TODAY}, backlog_blocks_from: {D56} }}\n"


def _wf(*jobs):
    return "name: scan second\non: push\njobs:\n" + "".join(jobs)


@pytest.mark.parametrize("shape", ["botpr", "guard"])
def test_two_aliases_of_one_extractor_in_one_change_are_refused(tmp_path, shape):
    reg_both = BASE_REG + _entry(WF, "javascript", "typescript")
    forms = {
        "one matrix": {WF: SCAN_BASE[WF] + job("more", "javascript, typescript", HONEST), AA.FILE_REL: reg_both},
        "two jobs": {WF: SCAN_BASE[WF] + job("js", "javascript", HONEST) + job("ts", "typescript", HONEST),
                     AA.FILE_REL: reg_both},
        "three ids": {WF: SCAN_BASE[WF] + job("more", "javascript, typescript, javascript-typescript", HONEST),
                      AA.FILE_REL: BASE_REG + _entry(WF, "javascript", "typescript", "javascript-typescript")},
        "two workflows": {WF: SCAN_BASE[WF] + job("js", "javascript", HONEST), SECOND: _wf(job("ts", "typescript", HONEST)),
                          AA.FILE_REL: BASE_REG + _entry(WF, "javascript") + _entry(SECOND, "typescript")},
    }
    for name, files in forms.items():
        fails = problems(tmp_path / name.replace(" ", "-"), files, base=SCAN_BASE, shape=shape)
        assert any("one CodeQL extractor (javascript-typescript)" in d for _r, d in fails), (name, fails)
        assert refused(fails), (name, fails)


@pytest.mark.parametrize("shape", ["botpr", "guard"])
def test_one_id_in_two_jobs_or_one_new_language_is_still_allowed(tmp_path, shape):
    head = SCAN_BASE[WF] + job("more", "lang-n", HONEST) + job("again", "lang-n", HONEST)
    assert problems(tmp_path, {WF: head, AA.FILE_REL: BASE_REG + _entry(WF, "lang-n")}, base=SCAN_BASE, shape=shape) == []
    head = SCAN_BASE[WF] + job("more", "javascript-typescript", HONEST)
    assert problems(tmp_path / "2", {WF: head, AA.FILE_REL: BASE_REG + _entry(WF, "javascript-typescript")},
                    base=SCAN_BASE, shape=shape) == []


# ---------------------------------------------------------------- SEC9-4: the job shape at run time


def _held(tmp_path, files, *langs):
    aa = AA.parse(yaml.safe_load(BASE_REG + _entry(WF, *langs)))
    write(tmp_path, files)
    return AA.unshared_scans(aa, tmp_path)


def test_a_registered_workflow_with_an_odd_job_holds_nothing(tmp_path):
    good = {WF: SCAN_BASE[WF].replace("lang-a", "lang-n"), OTHER: SCAN_BASE[OTHER]}
    held = _held(tmp_path, good, "lang-n")
    assert held.scan_until(f"{WF}:scan", f"{WF}:scan/language:lang-n", TODAY) == D56 and held.suspended == []
    # a person's copy keeps the registered matrix value and hard-codes another language
    odd = {WF: good[WF] + job("copy", "lang-n", "lang-p")}
    held = _held(tmp_path, odd, "lang-n")
    assert held.of("scans") == [] and held.scan_until(f"{WF}:copy", f"{WF}:copy/language:lang-n", TODAY) is None
    assert "job copy: init languages must be exactly" in held.suspended[0][1], held.suspended
    # a category input on the analyze step
    analyze = f"      - uses: github/codeql-action/analyze@{'a' * 40}\n"
    cat = {WF: good[WF].replace(analyze, analyze + "        with:\n          category: x\n")}
    assert cat[WF] != good[WF]
    held = _held(tmp_path, cat, "lang-n")
    assert held.of("scans") == [] and "category" in held.suspended[0][1], held.suspended


def test_a_byte_order_mark_alone_is_no_named_language(tmp_path):
    assert AA._resolve("\ufeff", {}) == [AA.UNRESOLVED]   # noqa: SLF001
    held = _held(tmp_path, {WF: SCAN_BASE[WF].replace("lang-a", "lang-n"),
                            OTHER: SCAN_BASE[OTHER].replace(f"languages: {HONEST}", "languages: \"\\ufeff\"")}, "lang-n")
    assert held.of("scans") == [] and "not named" in held.suspended[0][1], held.suspended


# ---------------------------------------------------------------- SEC9-3: a suspended hold says why


@pytest.mark.parametrize("files,why", [
    ({OTHER: "jobs: [\n"}, "person-scan.yml does not read as a workflow"),
    ({OTHER: SCAN_BASE[OTHER].replace(f"languages: {HONEST}", "languages: ''")}, "person-scan.yml has a code scanning job"),
    ({OTHER: SCAN_BASE[OTHER].replace("lang-p", "lang-n")}, "person-scan.yml (lang-n) scans the same language"),
])
def test_unshared_scans_names_why_it_holds_nothing(tmp_path, files, why):
    held = _held(tmp_path, {WF: SCAN_BASE[WF].replace("lang-a", "lang-n"), OTHER: SCAN_BASE[OTHER], **files}, "lang-n")
    assert held.of("scans") == []
    assert [e.workflow for e, _r in held.suspended] == [WF] and why in held.suspended[0][1], held.suspended
    notes = AA.nightly_notes(held, TODAY)
    assert any("hold suspended" in n and why in n for n in notes), notes


def test_a_cut_language_is_suspended_and_the_rest_still_held(tmp_path):
    files = {WF: SCAN_BASE[WF].replace("lang-a", "lang-n, lang-q"), OTHER: SCAN_BASE[OTHER].replace("lang-p", "lang-q")}
    held = _held(tmp_path, files, "lang-n", "lang-q")
    assert [e.languages for e in held.of("scans")] == [("lang-n",)]
    assert [e.languages for e, _r in held.suspended] == [("lang-q",)]


def test_est07_says_why_a_registered_hold_does_not_apply(tmp_path):
    reg_ = reg(scans=[{"workflow": WF, "languages": ["lang-n"], "added": "2026-12-23", "backlog_blocks_from": "2027-02-17"}])
    write(tmp_path, {WF: "jobs: [\n"})
    held = AA.unshared_scans(reg_, tmp_path)
    o = _est07([_alert(1, key=f"{WF}:scan", cat=f"{WF}:scan/language:lang-n")],
               datetime(2027, 2, 10, tzinfo=timezone.utc), held)
    # not held: alert 1 counts with the normal deadline (past), and the NOTICE names the cause
    assert o.status == "FAIL" and "code scanning #1" in o.detail, o
    assert not any(n.startswith("held until") for n in o.notice), o.notice
    assert any(f"not held: {WF} does not read" in n for n in o.notice), o.notice


def test_nightly_and_backlog_report_list_a_suspended_hold(tmp_path, monkeypatch):
    """The harness repo (central): the notes read the registry as EST-07 holds it."""
    today = date(2027, 2, 10)
    monkeypatch.setenv("HARNESS_CENTRAL", "1")
    monkeypatch.setenv("HARNESS_REPO_ROOT", str(tmp_path))
    write(tmp_path, {".github/workflows/x.yml": "jobs: [\n"})
    scan = {"workflow": ".github/workflows/x.yml", "languages": ["lang-n"], "added": "2026-12-23",
            "backlog_blocks_from": "2027-02-17"}
    monkeypatch.setattr(AA, "load_central", lambda *a, **k: reg(scans=[scan]))
    notes = health.agent_added_notes(today)
    assert any("hold suspended" in n and "x.yml does not read" in n for n in notes), notes
    assert not any("start to block" in n for n in notes), notes
    lines = backlog_report.build(today, settings_dir=tmp_path, central_dir=HARNESS / "config").sections[
        "Agent-added checks: blocking soon or postponed"]
    assert any("hold suspended" in n for n in lines) and not any("start to block" in n for n in lines), lines


def test_the_real_tree_suspends_nothing():
    from harnesslib import paths
    from test_400_fxr7_n_sec import ROOT
    held = AA.unshared_scans(AA.load_central(paths.central_config()), ROOT)
    assert held.suspended == [] and held.of("scans")
