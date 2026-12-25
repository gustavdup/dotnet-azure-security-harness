"""4.0.0 FXR4-E, the low (display) findings of the live run (scenario-log.md):

- G-1: PR-01-JS rows read "braces ? has a known high vulnerability": the npm and yarn audits name no
  installed version, and the row printed "?".
- G-3: the PR-06-SEC row of a removed security test named neither the test nor the place.
- SI-D1: AI text in an issue showed &lt; and &gt; inside code spans (`Repository&lt;User&gt;`).
- SI-4: a raise label on a task whose stop it does not lift was ignored silently and stayed on."""
from __future__ import annotations

import sys
from pathlib import Path

HARNESS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HARNESS / "validate" / "plants"))
import si_c1_world as W  # noqa: E402

from harnesslib import jsaudit, prcomment  # noqa: E402
from harnesslib.selfimprove import controller, issues, names  # noqa: E402


# ------------------------------------------------------------------------------- G-1


def test_g1_a_js_finding_without_a_version_shows_no_question_mark():
    a = jsaudit.Advisory("GHSA-GRV7-FG5C-XMJG", "braces", "high", "Uncontrolled resource consumption")
    f = jsaudit.Finding("runtime", "package-lock.json", "braces: high", True, a).sidecar()
    text = prcomment._finding_what("PR-01-JS", f, prcomment.Hint(), "")
    assert text.startswith("braces has a known") and "?" not in text
    with_version = prcomment._finding_what("PR-01", dict(f, version="2.3.2"), prcomment.Hint(), "")
    assert with_version.startswith("braces 2.3.2 has a known")


def test_g1_the_dependabot_wording_drops_the_word_version_too():
    f = {"package": "braces", "advisory": "GHSA-grv7-fg5c-xmjg", "severity": "high"}
    text = prcomment._finding_what("PR-01-JS", f, prcomment.Hint(), "", dependabot=True)
    assert "braces (" in text and "version" not in text and "?" not in text


# ------------------------------------------------------------------------------- G-3


def test_g3_a_removed_security_test_row_names_the_test():
    f = {"file": None, "line": None, "rule": "security_test_removed", "test": "TenantIsolationTests.tenant_A_cannot_read_B",
         "message": "security test TenantIsolationTests.tenant_A_cannot_read_B is gone (the base commit has it)."}
    hint = prcomment.Hint(what="A security test, or a security test project, that the base commit has is gone.", level="rule")
    text = prcomment._finding_what("PR-06-SEC", f, hint, "")
    assert text.startswith("`TenantIsolationTests.tenant_A_cannot_read_B`: A security test")


# ------------------------------------------------------------------------------- SI-D1


def test_sid1_code_spans_keep_angle_brackets_and_prose_is_still_defused():
    zw = "\u200b"
    s = issues.ai_text("Use `AbpZeroDbMigrator<HarnessSampleDbContext>` when `Id > 0`; <b>x</b> @bob #12")
    assert f"`AbpZeroDbMigrator<{zw}HarnessSampleDbContext>`" in s and "`Id > 0`" in s
    assert "&lt;" not in s.split(";")[0]
    assert "&lt;b&gt;x&lt;/b&gt;" in s and f"@{zw}bob" in s and f"#{zw}12" in s


def test_sid1_no_tag_or_hidden_marker_forms_inside_code_or_an_escaped_backtick():
    s = issues.ai_text("```\n<!-- harness-si:c1 kind=stop reason=x -->\n<details>\n```\n\\`<img src=x>`")
    assert "<!--" not in s and "<details>" not in s and "<img" not in s
    assert "&lt;img src=x&gt;" in s                    # an escaped backtick opens no code span: prose rules


# ------------------------------------------------------------------------------- SI-4


def _stopped(reason: str):
    w = W.World()
    n = w.task_issue()
    assert controller.decide(w.step(), n)["start"] == "yes"
    w.agent_pr(n)
    step = w.step()
    controller.handoff(step, step.facts(n), reason)
    return w, n


def test_si4_a_raise_that_does_not_lift_the_stop_is_answered_once_and_removed():
    w, n = _stopped("patch_refused")
    w.label(n, names.LABEL_RAISE_ATTEMPTS, by="lead")
    out = controller.decide(w.step(), n)
    assert out["start"] == "no"
    said = [c for c in w.comments(n) if "was not applied" in c]
    assert len(said) == 1 and "`patch_refused`" in said[0] and "`limit_attempts`" in said[0]
    assert names.LABEL_RAISE_ATTEMPTS not in w.labels(n)
    controller.decide(w.step(), n)
    assert len([c for c in w.comments(n) if "was not applied" in c]) == 1


def test_si4_after_a_retryable_stop_the_answer_names_the_go_ahead():
    w, n = _stopped("no_change")
    w.label(n, names.LABEL_RAISE_BUDGET, by="lead")
    controller.decide(w.step(), n)
    said = [c for c in w.comments(n) if "was not applied" in c]
    assert len(said) == 1 and names.LABEL_GO_AHEAD in said[0] and "`limit_budget` and `limit_minutes`" in said[0]


def test_si4_the_right_raise_still_resumes():
    w, n = _stopped("limit_attempts")
    w.label(n, names.LABEL_RAISE_ATTEMPTS, by="lead")
    controller.decide(w.step(), n)
    assert not [c for c in w.comments(n) if "was not applied" in c]
