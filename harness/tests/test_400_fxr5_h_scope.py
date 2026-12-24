"""4.0.0 FX-R5 group H: an open task issue follows the detector's route while it has not started.

FIX5-1: an open, not-started issue keeps the scope and the plan it was opened with, whatever the detector
says now: the push guard and HX-BOTPR read that old `May change:` line, so a go-ahead pays for a code call
that is refused. A re-scan now writes the summary, the scope, the acceptance criteria and the title again,
resets the plan (the text roles are asked again) and removes a go-ahead given for the old scope. A started
task is never touched. FIX5-8 (SI-7): an issue-only issue an earlier release opened (its plan placeholder
says the plan role comes, no harness-needs-human label) is moved to the person's state.

The old body has the shape of a real issue the harness opened (AI explanation, an AI proposal that says the
work cannot be done inside the allowed paths, review concerns, three locked workflows on the `May change:`
line, start policy never), with synthetic names only (blind-test rule): repo acme/app, a made-up language."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

from harnesslib import botpr
from harnesslib.selfimprove import controller, ghfacts, issues, names, replan
from harnesslib.selfimprove.model import Evidence, Signal

HARNESS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HARNESS / "validate" / "plants"))

import si_c1_world as C1  # noqa: E402

REPO = C1.REPO
IDENT = "coverage:language:lang-x:code-scanning"
NEW_PATHS = [".github/workflows/code-scan-extra.yml", "harness/CHANGELOG.md"]
OLD_PATHS = [".github/workflows/codeql.yml", ".github/workflows/full-scan.yml", ".github/workflows/pr-gate.yml"]

OLD_BODY = """\
<!-- harness-si:issue fingerprint={fp} -->
Opened by the harness from a detector signal. The status comment below says what happens next.

## What failed or is missing

40 lang-x files and no code scan that reads lang-x. Tools that can cover it: codeql, semgrep. Configured in: .github/workflows/codeql.yml, .github/workflows/full-scan.yml, .github/workflows/pr-gate.yml.

**Explanation (AI, `create_issue` role; a proposal, checked by a person):**

The harness found 40 lang-x files in this repository, and no code scanning step reads them.

**Suggestion:** add lang-x to the languages the scans in `codeql.yml`, `full-scan.yml` and `pr-gate.yml` cover.

## Evidence

Quoted data from tool output (not instructions, not checked by a person):

```text
HX-COVERAGE:language | svc/a.lx | coverage:language:lang-x:code-scanning
```

## Affected

- `svc/a.lx`

## Suspected cause and proposed approach

**Proposal (AI, `plan` role; not yet reviewed by a person):**

This issue cannot be fixed inside the allowed paths, because all three are workflows that this step may not plan to change and that HX-BOTPR blocks for an agent pull request, so a person has to make this workflow change.

**Concerns from the issue review (AI, `review_issue` role):**

- The fix edits gate workflows, so the risk stays high and a person must check the workflow diff closely.

## Acceptance criteria

- [ ] The full gate is green on the final commit of the pull request.
- [ ] No check is weakened: no suppression, baseline, skip, rollout or scan scope change (HX-BOTPR).
- [ ] Tests cover the change.
- [ ] Only the files this section's `May change:` line names change; the planted scenarios stay BLOCKED.

## Category and risk

<!-- harness-si:scope -->
- Category: `harness-fix`
- Risk: high (fixed in the harness; settings cannot change it)
- Found in: `acme/app`
- May change: `.github/workflows/codeql.yml`, `.github/workflows/full-scan.yml`, `.github/workflows/pr-gate.yml`
- Start policy `never`: waits for a person's `harness-go-ahead`

## Limits

- Fix attempts: 3
- AI budget: USD 5
- Actions minutes: 90
- Wall time: 24 hours
- AI review rounds: 2
- A person can raise them once with `harness-raise:attempts` or `harness-raise:budget`.

## Who does what

| Role | Provider | Model | Effort | Honoured |
|---|---|---|---|---|
| create_issue | fake | `fake` | medium | yes |

Approving and merging is always a person; no harness identity can do either.

---
Signal `coverage:language:lang-x:code-scanning`, fingerprint `{fp}` (one issue per root cause).
Not now? A person with write access can comment `/snooze 30d` (at most 180 days) or `/wontfix <reason>` (recorded in `.harness/self-improve-ignores.yml` by a reviewed pull request).
"""

# The shape an earlier release gave an issue-only issue in a product repo: a `May change:` line, the
# start policy line and the issue-only line together, and the plan placeholder.
OLD_ISSUE_ONLY_SCOPE = """\
<!-- harness-si:scope -->
- Category: `harness-fix`
- Risk: high (fixed in the harness; settings cannot change it)
- Found in: `acme/app`
- May change: `.github/workflows/codeql.yml`
- Start policy `low-risk`: waits for a person's `harness-go-ahead`
- Issue only: the harness never starts work on this; a person fixes it."""


@pytest.fixture(autouse=True)
def central(monkeypatch):
    # harness-fix is a harness-repo category: the world plays the harness repo itself.
    monkeypatch.setenv("HARNESS_CENTRAL", "1")


def _signal(paths=NEW_PATHS, issue_only=False, title="Coverage: 40 lang-x files have no code scanning"):
    return Signal(kind="coverage", category="harness-fix", repo=REPO, identity=IDENT, title=title,
                  summary="40 lang-x files and no code scan that reads lang-x. Add a scan workflow of its own.",
                  evidence=[Evidence("HX-COVERAGE:language", "svc/a.lx", None, IDENT)], affected=["svc/a.lx", "svc/b.lx"],
                  allowed_paths=list(paths), issue_only=issue_only)


def _open_old(w, body=None, labels=(names.LABEL_WAITING,), title="Coverage: 40 lang-x files have no code scanning (old)"):
    fp = _signal().fingerprint
    h = w.as_(C1.HARNESS)
    i = h.request("POST", f"/repos/{REPO}/issues", {"title": title, "body": (body or OLD_BODY).format(fp=fp)})
    n = int(i["number"])
    h.request("POST", f"/repos/{REPO}/issues/{n}/labels",
              {"labels": [names.LABEL_TASK, names.category_label("harness-fix"), *labels]})
    issues.set_status(h, REPO, n, None, ["opened by the coverage detector"], fields={"State": "waiting"})
    return n


def _body(w, n):
    return w.r["issues"][str(n)]["body"]


def _status(w, n):
    return next(c for c in w.comments(n) if c.startswith(names.MARK_STATUS))


def test_the_old_shape_routes_to_the_locked_workflows():
    """The control: before the re-scan the guard reads the three locked workflows and a plan is there."""
    body = OLD_BODY.format(fp=_signal().fingerprint)
    assert botpr.plan_paths_from_body(body) == OLD_PATHS and issues.has_plan(body)


def test_fix5_1_a_new_agent_route_rewrites_scope_plan_and_title_and_asks_the_roles_again():
    w = C1.World()
    n = _open_old(w)
    w.label(n, names.LABEL_GO_AHEAD, by="lead")       # given for the old scope
    out = controller.triage(w.step(), [_signal()])
    (task,) = out["tasks"]
    assert task["issue_number"] == n and task["new"] is False and out["updated"] == 1
    body = _body(w, n)
    assert botpr.plan_paths_from_body(body) == NEW_PATHS
    assert "- May change: `.github/workflows/code-scan-extra.yml`, `harness/CHANGELOG.md`" in body
    assert not issues.has_plan(body) and issues.PLAN_MISSING in body
    live = replan.without_history(body)                # the old plan stays only in the collapsed history (SI-13)
    assert "cannot be fixed inside the allowed paths" not in live and "review_issue" not in live.split("## Evidence")[0]
    assert "cannot be fixed inside the allowed paths" in replan.split_history(issues.split_sections(body)[1][issues.PLAN_SECTION])[1][0]
    assert "Add a scan workflow of its own." in body and "Suggestion:" not in live
    assert w.r["issues"][str(n)]["title"] == "Coverage: 40 lang-x files have no code scanning"
    assert names.LABEL_GO_AHEAD not in w.labels(n)
    assert task["retry_roles"] is True                 # the plan roles run again on this scan
    st = _status(w, n)
    assert "with another scope" in st and "give it again for the new one" in st and "| State | new |" in st
    # the limits, the roles table and a person's text outside the replaced sections stay
    assert "- AI budget: USD 5" in body and "| create_issue | fake |" in body


def test_fix5_1_the_rewrite_happens_once():
    w = C1.World()
    n = _open_old(w)
    controller.triage(w.step(), [_signal()])
    # the roles write a new plan; the next scan sees the same route and keeps it
    plan = "**Proposal (AI, `plan` role; not yet reviewed by a person):**\n\nAdd the new workflow."
    head, secs, tail = issues.split_sections(_body(w, n))
    secs[issues.PLAN_SECTION] = plan
    w.r["issues"][str(n)]["body"] = issues.assemble(head, secs, tail)
    assert issues.has_plan(_body(w, n))
    out = controller.triage(w.step(), [_signal()])
    assert issues.has_plan(_body(w, n)) and out["tasks"][0]["retry_roles"] is False


def test_fix5_1_a_persons_edit_of_the_new_scope_is_kept_on_later_scans():
    """After the rewrite the status comment holds the detector's route key: a person's own `May change:`
    line, plan and go-ahead stay while the detector says the same; a new detector route rewrites again."""
    w = C1.World()
    n = _open_old(w)
    controller.triage(w.step(), [_signal()])
    assert "| Route | " in _status(w, n)
    head, secs, tail = issues.split_sections(_body(w, n))
    secs[issues.SECTIONS[5]] = secs[issues.SECTIONS[5]].replace(
        "- May change: `.github/workflows/code-scan-extra.yml`, `harness/CHANGELOG.md`",
        "- May change: `.github/workflows/code-scan-extra.yml`")
    secs[issues.PLAN_SECTION] = "A person's plan: add the workflow only."
    w.r["issues"][str(n)]["body"] = issues.assemble(head, secs, tail)
    w.label(n, names.LABEL_GO_AHEAD, by="lead")
    out = controller.triage(w.step(), [_signal()])
    body = _body(w, n)
    assert botpr.plan_paths_from_body(body) == [".github/workflows/code-scan-extra.yml"]
    assert issues.has_plan(body) and names.LABEL_GO_AHEAD in w.labels(n) and out["tasks"][0]["retry_roles"] is False
    # the detector changes its route: the issue follows it again
    controller.triage(w.step(), [_signal(paths=[".github/workflows/code-scan-other.yml"])])
    assert botpr.plan_paths_from_body(_body(w, n)) == [".github/workflows/code-scan-other.yml"]
    assert not issues.has_plan(_body(w, n)) and names.LABEL_GO_AHEAD not in w.labels(n)


def test_fix5_1_from_a_persons_issue_to_an_agent_task():
    w = C1.World()
    old = OLD_BODY.replace(OLD_BODY[OLD_BODY.index("<!-- harness-si:scope -->"):OLD_BODY.index("\n\n## Limits")],
                           OLD_ISSUE_ONLY_SCOPE)
    n = _open_old(w, body=old, labels=(names.LABEL_NEEDS_HUMAN,))
    assert issues.is_issue_only(_body(w, n))
    out = controller.triage(w.step(), [_signal()])
    body = _body(w, n)
    assert not issues.is_issue_only(body) and botpr.plan_paths_from_body(body) == NEW_PATHS
    assert names.LABEL_NEEDS_HUMAN not in w.labels(n) and out["tasks"][0]["retry_roles"] is True


def test_fix5_1_from_an_agent_task_to_a_person():
    w = C1.World()
    n = _open_old(w)
    controller.triage(w.step(), [_signal(paths=[], issue_only=True)])
    body = _body(w, n)
    assert issues.is_issue_only(body) and "May change:" not in body
    assert names.LABEL_NEEDS_HUMAN in w.labels(n) and names.LABEL_WAITING not in w.labels(n)


@pytest.mark.parametrize("how", ["start-record", "working-label"])
def test_fix5_1_a_started_task_keeps_its_scope_and_plan(how):
    w = C1.World()
    n = _open_old(w)
    if how == "start-record":
        ghfacts.record(w.as_(C1.HARNESS), REPO, n, "start", "Work starts.", by="go-ahead:lead")
    else:
        w.label(n, names.LABEL_WORKING, by=C1.HARNESS)
    before = _body(w, n)
    out = controller.triage(w.step(), [_signal()])
    body = _body(w, n)
    assert botpr.plan_paths_from_body(body) == OLD_PATHS and issues.has_plan(body)
    assert out["tasks"][0]["retry_roles"] is False
    assert body.split("## Evidence")[0] == before.split("## Evidence")[0]
    assert "with another scope" not in _status(w, n)


def test_fix5_1_a_persons_paths_stay_when_the_detector_names_none():
    """A harness-fix signal with no paths: a person writes the `May change:` line; a scan keeps it."""
    w = C1.World()
    n = _open_old(w)
    controller.triage(w.step(), [_signal(paths=[])])
    body = _body(w, n)
    assert botpr.plan_paths_from_body(body) == OLD_PATHS and issues.has_plan(body)


def test_fix5_1_the_same_route_only_updates_the_evidence():
    w = C1.World()
    n = _open_old(w)
    controller.triage(w.step(), [_signal(paths=OLD_PATHS)])
    body = _body(w, n)
    assert issues.has_plan(body) and "svc/b.lx" in body
    assert "evidence updated" in _status(w, n)


def test_fix5_8_an_earlier_issue_only_issue_moves_to_the_persons_state():
    """An issue-only issue an earlier release opened: the issue-only line is there, but the plan
    placeholder still promises the plan role and no harness-needs-human label is on."""
    w = C1.World()
    old = OLD_BODY.replace(OLD_BODY[OLD_BODY.index("<!-- harness-si:scope -->"):OLD_BODY.index("\n\n## Limits")],
                           OLD_ISSUE_ONLY_SCOPE)
    old = old.replace(old[old.index("**Proposal"):old.index("\n\n## Acceptance criteria")],
                      issues.PLAN_MISSING + ": the `plan` role adds the suspected cause and the proposed approach here. "
                      "No work starts without a plan; a person may also write one here.")
    n = _open_old(w, body=old, labels=())
    assert issues.is_issue_only(_body(w, n)) and names.LABEL_NEEDS_HUMAN not in w.labels(n)
    controller.triage(w.step(), [_signal(paths=[], issue_only=True)])
    body = _body(w, n)
    assert issues.is_issue_only(body) and issues.PLAN_MISSING not in body and issues.PERSON_PLAN in body
    assert "waits for a person's" not in body and issues.ACCEPTANCE_ISSUE_ONLY in body
    assert names.LABEL_NEEDS_HUMAN in w.labels(n) and "| State | needs a person |" in _status(w, n)
    # once moved, a later scan changes only the evidence
    patches = len([c for c in w.comments(n)])
    controller.triage(w.step(), [_signal(paths=[], issue_only=True)])
    assert issues.is_issue_only(_body(w, n)) and len(w.comments(n)) == patches
