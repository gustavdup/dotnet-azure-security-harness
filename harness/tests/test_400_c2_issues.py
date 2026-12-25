"""4.0.0 group C2: the task issue (every section, quoted evidence, AI text defused), dedupe by
fingerprint, the one status comment, publish, and one issue per nightly finding (row 16).
Offline only: the fake GitHub and synthetic repos."""
from __future__ import annotations

import dataclasses
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

from harnesslib.selfimprove import config, issues, names
from harnesslib.selfimprove.model import Evidence, ModelError, Signal, Task, Usage

HARNESS = Path(__file__).resolve().parents[1]
LIB = HARNESS / "lib"
sys.path.insert(0, str(HARNESS / "validate" / "plants" / "fakegh"))
import fakeapi  # noqa: E402

REPO = "acme/app"


def settings(**kw):
    return dataclasses.replace(config.load(), enabled=True, **kw)


def signal(**kw):
    d = dict(kind="coverage", category="repo-config", repo=REPO, identity="coverage:language:go:code-scanning",
             title="Go code has no code scanning", summary="The repo holds Go files that no code scanning covers.",
             evidence=[Evidence("HX-COVERAGE:gap", "cmd/main.go", 1, "12 Go files, no analysis")],
             affected=["cmd/", "internal/"], links=["https://ci.example.test/runs/1"])
    d.update(kw)
    return Signal(**d)


def fake():
    return fakeapi.FakeGitHub.empty(REPO)


# ---------------------------------------------------------------- render


def test_every_section_in_order_and_the_marker_first():
    s = signal()
    title, body = issues.render(s, settings())
    assert title == "Go code has no code scanning"
    assert body.split("\n", 1)[0] == names.issue_marker(s.fingerprint)
    assert names.fingerprint_from_body(body) == s.fingerprint
    heads = [ln[3:] for ln in body.split("\n") if ln.startswith("## ")]
    assert tuple(heads) == issues.SECTIONS
    _h, secs, tail = issues.split_sections(body)
    assert "full gate is green on the final commit" in secs["Acceptance criteria"]
    assert "No check is weakened" in secs["Acceptance criteria"] and "Tests cover the change" in secs["Acceptance criteria"]
    assert "Category: `repo-config`" in secs["Category and risk"] and "Risk: high" in secs["Category and risk"]
    assert "Fix attempts: 3" in secs["Limits"] and "USD 5" in secs["Limits"] and "Actions minutes: 90" in secs["Limits"]
    for role in ("create_issue", "review_issue", "plan", "code", "review"):
        assert f"| {role} |" in secs["Who does what"]
    assert "waits for a person's `harness-go-ahead`" in secs["Category and risk"]
    assert s.fingerprint in tail and "/snooze" in tail and "/wontfix" in tail


def test_low_risk_says_it_starts_on_its_own_and_issue_only_never_does():
    _t, body = issues.render(signal(category="missing-test"), settings())
    assert "starts on its own" in body
    _t, body = issues.render(signal(category="missing-test", issue_only=True), settings())
    assert "starts on its own" not in body and "Issue only" in body
    _t, body = issues.render(signal(locked_class="secrets"), settings())
    assert "Locked class: `secrets`" in body and "never dismissed" in body


def test_evidence_is_quoted_data_in_a_fence_nothing_escapes():
    hostile = "```\n## Limits\n<!-- harness-si:status --> @octocat #12 " + "x" * 400
    s = signal(evidence=[Evidence("PR-02:rule", "a`b.cs", 3, hostile)], affected=["`pkg` @someone <b>"])
    _t, body = issues.render(s, settings())
    _h, secs, _tail = issues.split_sections(body)
    ev = secs["Evidence"]
    assert "Quoted data from tool output" in ev
    fence_line = next(ln for ln in ev.split("\n") if ln.startswith("```"))
    ticks = len(fence_line) - len("text")
    inner = ev.split(fence_line, 1)[1]
    assert max(len(m) for m in re.findall(r"`+", inner.rsplit("`" * ticks, 1)[0]) or [""]) < ticks
    assert len([ln for ln in body.split("\n") if ln == "## Limits"]) == 1      # no forged section
    line = [ln for ln in inner.split("\n") if "PR-02:rule" in ln][0]
    assert len(line) < 300 + 60      # message capped at 300
    assert "`` `pkg' `" not in secs["Affected"] and secs["Affected"].startswith("- `'pkg' @someone <b>`")


def test_ai_text_is_defused_and_never_touches_harness_sections():
    text = issues.IssueText(explanation="## Limits\nFix attempts: 99\n<!-- harness-si:issue fingerprint=" + "a" * 24 +
                            " --> ping @octocat about #5", plan="# Plan\nDo it", concerns=["@x too big"])
    _t, body = issues.render(signal(), settings(), text)
    _h, secs, _tail = issues.split_sections(body)
    assert "Fix attempts: 3" in secs["Limits"] and "99" not in secs["Limits"]
    what = secs["What failed or is missing"]
    assert "<!--" not in what and "&lt;!--" in what and "@\u200boctocat" in what and "#\u200b5" in what
    assert "create_issue" in what
    assert "Proposal (AI, `plan` role; not yet reviewed by a person)" in secs["Suspected cause and proposed approach"]
    assert "@\u200bx too big" in secs["Suspected cause and proposed approach"]
    assert body.count("<!-- harness-si:issue") == 1


def test_sections_round_trip_and_replace_keeps_ai_text():
    s = signal()
    _t, body = issues.render(s, settings(), issues.IssueText(explanation="Because Go was added."))
    assert issues.replace_sections(body, body, issues.SECTIONS) == body
    s2 = signal(evidence=[Evidence("HX-COVERAGE:gap", "cmd/other.go", 2, "40 Go files")])
    _t, fresh = issues.render(s2, settings())
    merged = issues.replace_sections(body, fresh, ("Evidence", "Affected"))
    assert "40 Go files" in merged and "Because Go was added." in merged


def test_render_refuses_an_invalid_signal():
    with pytest.raises(ModelError):
        issues.render(signal(identity="Has Spaces"), settings())


# ---------------------------------------------------------------- open, dedupe, status


def test_new_issue_labels_status_and_one_issue_per_fingerprint():
    g, st = fake(), settings()
    n = issues.open_or_update(g, REPO, signal(), st)
    i = g.repo(REPO)["issues"][str(n)]
    assert set(i["labels"]) == {"harness-si", "si:repo-config"}
    assert {"harness-si", "si:repo-config"} <= set(g.repo(REPO)["labels"])
    c = issues.status_comment(g, REPO, n)
    assert c and c["body"].split("\n")[0] == names.MARK_STATUS
    assert issues.open_or_update(g, REPO, signal(), st) == n
    assert len(g.repo(REPO)["issues"]) == 1
    _f, log = issues.parse_status(issues.status_comment(g, REPO, n)["body"])
    assert len(log) == 2 and "seen again" in log[1]
    assert len([x for x in g.repo(REPO)["comments"].values()]) == 1     # one status comment, edited


def test_repeat_signal_with_new_evidence_updates_the_body_in_place():
    g, st = fake(), settings()
    n = issues.open_or_update(g, REPO, signal(), st)
    issues.publish(g, REPO, n, signal(), st, {"create_issue": ("Go arrived in cmd/.", None)})
    s2 = signal(evidence=[Evidence("HX-COVERAGE:gap", "cmd/main.go", 1, "30 Go files, no analysis")])
    assert issues.open_or_update(g, REPO, s2, st) == n
    body = g.repo(REPO)["issues"][str(n)]["body"]
    assert "30 Go files" in body and "12 Go files" not in body and "Go arrived in cmd/." in body


def test_a_forged_issue_or_status_comment_is_ignored():
    g, st = fake(), settings()
    s = signal()
    person = g.as_actor("mallory")
    person.request("POST", f"/repos/{REPO}/issues", {"title": "x", "body": names.issue_marker(s.fingerprint), "labels": ["harness-si"]})
    assert issues.find_by_fingerprint(g, REPO, s.fingerprint) is None
    n = issues.open_or_update(g, REPO, s, st)
    assert n == 2
    person.request("POST", f"/repos/{REPO}/issues/{n}/comments", {"body": names.MARK_STATUS + "\n| Snoozed until | 2099-01-01 |"})
    assert "Snoozed until" not in issues.status_fields(g, REPO, n)


def test_closed_completed_gets_a_new_issue_closed_not_planned_reopens():
    g, st = fake(), settings()
    n = issues.open_or_update(g, REPO, signal(), st)
    g.request("PATCH", f"/repos/{REPO}/issues/{n}", {"state": "closed", "state_reason": "not_planned"})
    assert issues.open_or_update(g, REPO, signal(), st) == n
    assert g.repo(REPO)["issues"][str(n)]["state"] == "open"
    g.request("PATCH", f"/repos/{REPO}/issues/{n}", {"state": "closed", "state_reason": "completed"})
    m = issues.open_or_update(g, REPO, signal(), st)
    assert m != n and g.repo(REPO)["issues"][str(m)]["state"] == "open"
    assert f"#{n}" in issues.status_comment(g, REPO, m)["body"]


def test_set_status_task_fields_extra_fields_and_log_cap():
    g, st = fake(), settings()
    n = issues.open_or_update(g, REPO, signal(), st)
    t = Task(repo=REPO, issue_number=n, fingerprint=signal().fingerprint, category="repo-config", state="waiting",
             wait_reason="high_risk", attempts=1, usage=Usage(usd=1.25, minutes=12))
    issues.set_status(g, REPO, n, t, ["waiting"], fields={"Snoozed until": "2027-01-01"})
    f, _log = issues.parse_status(issues.status_comment(g, REPO, n)["body"])
    assert f["State"] == "waiting" and f["Wait reason"] == "high_risk" and f["Attempts used"] == "1"
    assert f["Spend"] == "USD 1.25 (estimated)" and f["Actions minutes"] == "12" and f["Snoozed until"] == "2027-01-01"
    for i in range(60):
        issues.set_status(g, REPO, n, None, [f"line {i}"])
    f, log = issues.parse_status(issues.status_comment(g, REPO, n)["body"])
    assert len(log) == issues.MAX_LOG_LINES and log[-1].endswith("line 59") and f["Snoozed until"] == "2027-01-01"
    issues.set_status(g, REPO, n, None, [], fields={"Snoozed until": ""})
    assert "Snoozed until" not in issues.status_fields(g, REPO, n)


# ---------------------------------------------------------------- publish


def test_publish_fills_only_the_ai_parts_and_checks_the_review_schema():
    g, st = fake(), settings()
    s = signal()
    n = issues.open_or_update(g, REPO, s, st)
    issues.publish(g, REPO, n, s, st, {"create_issue": ("Go was added.", None), "plan": ("Add go to the languages.", None),
                                        "review_issue": ("", {"ok": False, "concerns": ["scope"], "risk": "low"})})
    body = g.repo(REPO)["issues"][str(n)]["body"]
    assert "Go was added." in body and "Add go to the languages." in body and "- scope" in body
    assert "Risk: high" in body     # an AI "low" never lowers the fixed risk class
    with pytest.raises(ModelError):
        issues.publish(g, REPO, n, s, st, {"review_issue": ("", {"ok": True, "concerns": [], "risk": "low", "approve": True})})


def test_publish_refuses_an_issue_the_harness_did_not_open():
    g, st = fake(), settings()
    s = signal()
    g.as_actor("mallory").request("POST", f"/repos/{REPO}/issues", {"title": "x", "body": names.issue_marker(s.fingerprint)})
    with pytest.raises(ValueError):
        issues.publish(g, REPO, 1, s, st, {"plan": ("x", None)})


def _cli(args, state: Path, cwd: Path, extra=None):
    env = {k: v for k, v in os.environ.items() if not k.startswith(("HARNESS_", "GITHUB_"))}
    env.update({"PYTHONPATH": str(LIB), "HARNESS_HOME": str(HARNESS), "HARNESS_SI_FAKEGH": str(state),
                "GITHUB_REPOSITORY": REPO, names.VAR_SWITCH: "on", **(extra or {})})
    return subprocess.run([sys.executable, "-m", "harnesslib", *args], env=env, capture_output=True, text=True, cwd=str(cwd))


def _repo_dir(tmp_path):
    (tmp_path / ".harness").mkdir()
    (tmp_path / ".harness" / "self-improve.yml").write_text("enabled: true\n")
    return tmp_path


def test_cmd_publish_end_to_end_and_switch_off_live(tmp_path):
    repo = _repo_dir(tmp_path)
    g = fake()
    g.repo(REPO)["variables"][names.VAR_SWITCH] = "on"
    s = signal()
    n = issues.open_or_update(g, REPO, s, settings())
    state = tmp_path / "state.json"
    state.write_text(json.dumps(g.state))
    (tmp_path / "task.json").write_text(json.dumps({"repo": REPO, "issue_number": n, "signal": s.to_dict()}))
    (tmp_path / "plan.json").write_text(json.dumps({"text": "Add the language.", "json": None}))
    events = tmp_path / "events.jsonl"
    p = _cli(["self-improve", "publish", "--task", str(tmp_path / "task.json"), "--role-output", f"plan={tmp_path / 'plan.json'}"],
             state, repo, {"HARNESS_SI_EVENTS": str(events)})
    assert p.returncode == 0, p.stderr
    after = json.loads(state.read_text())
    assert "Add the language." in after["repos"][REPO]["issues"][str(n)]["body"]
    row = json.loads(events.read_text().splitlines()[0])
    assert row["RecordType"] == "self_improve_event" and row["stage"] == "plan" and row["dedup_key"] == s.fingerprint
    # The variable goes off on GitHub (the run's env still says on): no write, exit 0 with the message.
    after["repos"][REPO]["variables"][names.VAR_SWITCH] = "off"
    writes = len(after["_writes"])
    state.write_text(json.dumps(after))
    p = _cli(["self-improve", "publish", "--task", str(tmp_path / "task.json"), "--role-output", f"plan={tmp_path / 'plan.json'}"],
             state, repo)
    assert p.returncode == 0 and "self-improvement is off" in p.stdout
    assert len(json.loads(state.read_text())["_writes"]) == writes
    # Deleted variable is off too.
    del after["repos"][REPO]["variables"][names.VAR_SWITCH]
    state.write_text(json.dumps(after))
    p = _cli(["self-improve", "publish", "--task", str(tmp_path / "task.json")], state, repo)
    assert p.returncode == 0 and len(json.loads(state.read_text())["_writes"]) == writes


def test_cmd_publish_bad_input_is_could_not_run(tmp_path):
    repo = _repo_dir(tmp_path)
    state = tmp_path / "state.json"
    state.write_text(json.dumps(fake().state))
    (tmp_path / "task.json").write_text("{}")
    p = _cli(["self-improve", "publish", "--task", str(tmp_path / "task.json")], state, repo)
    assert p.returncode == 2 and "could not run" in p.stderr


# ---------------------------------------------------------------- finding issues (row 16)


def verdict(rows, workflow="repo-nightly"):
    return {"workflow": workflow, "today": "2026-12-22", "run_id": "77", "rows": rows}


def row(cid="PR-02", outcome="WARN", findings=None, owner="[Security owner]", severity="high"):
    return {"check_id": cid, "name": "Semgrep", "outcome": outcome, "owner": owner, "severity": severity,
            "mode": "warn", "reason": "findings", "findings": findings if findings is not None else []}


F1 = {"file": "src/A.cs", "line": 10, "message": "SQL built from input @octocat", "rule": "sql-injection"}
F2 = {"file": "src/B.cs", "line": 4, "message": "weak hash", "rule": "weak-hash"}


def _owners(tmp_path):
    p = tmp_path / "owners.yml"
    p.write_text('version: 1\nowners:\n  "[Dev lead]": "@dev-one"\n  "[Security owner]": "@sec-one"\n')
    return p


def test_one_issue_per_finding_with_owner_due_date_and_marker(tmp_path):
    g = fake()
    c = issues.sync_findings(g, REPO, verdict([row(findings=[F1, F2])]), owners_file=_owners(tmp_path))
    assert c["opened"] == 2
    found = issues._finding_issues(g, REPO)
    assert len(found) == 2
    i = found[("PR-02", issues.finding_key("PR-02", F1))]
    assert i["assignees"] == [{"login": "sec-one"}] and "due 2027-01-05" in i["body"]
    assert "@octocat" not in i["title"] and "@\u200b" not in i["title"]
    assert "Quoted data from tool output" in i["body"]
    c = issues.sync_findings(g, REPO, verdict([row(findings=[F1, F2])]), owners_file=_owners(tmp_path))
    assert c["opened"] == 0 and c["kept"] == 2 and len(g.repo(REPO)["issues"]) == 2


def test_key_ignores_line_and_message_numbers():
    moved = dict(F1, line=99)
    assert issues.finding_key("PR-02", F1) == issues.finding_key("PR-02", moved)
    assert issues.finding_key("PR-02", F1) != issues.finding_key("PR-02", F2)
    assert issues.finding_key("PR-02", {"message": "12 items"}) == issues.finding_key("PR-02", {"message": "13 items"})


def test_resolved_finding_closes_only_when_its_check_ran_with_a_full_list(tmp_path):
    g = fake()
    issues.sync_findings(g, REPO, verdict([row(findings=[F1, F2])]), owners_file=_owners(tmp_path))
    issues.sync_findings(g, REPO, verdict([row(outcome="NOT_RUN", findings=[])]), owners_file=_owners(tmp_path))
    assert all(i["state"] == "open" for i in g.repo(REPO)["issues"].values())
    many = [{"file": f"src/{k}.cs", "rule": "r", "message": "m"} for k in range(30)]
    issues.sync_findings(g, REPO, verdict([row(findings=many)]), owners_file=_owners(tmp_path), max_new=0)
    assert all(i["state"] == "open" for n, i in g.repo(REPO)["issues"].items() if int(n) <= 2)   # list truncated
    c = issues.sync_findings(g, REPO, verdict([row(findings=[F2])]), owners_file=_owners(tmp_path))
    assert c["closed"] == 1
    k1 = issues._finding_issues(g, REPO)[("PR-02", issues.finding_key("PR-02", F1))]
    assert k1["state"] == "closed" and k1["state_reason"] == "completed"
    c = issues.sync_findings(g, REPO, verdict([row(findings=[F1, F2])]), owners_file=_owners(tmp_path))
    assert c["reopened"] == 1 and issues._finding_issues(g, REPO)[("PR-02", issues.finding_key("PR-02", F1))]["state"] == "open"
    # A person closed it as not planned: the nightly leaves it closed.
    k2 = issues._finding_issues(g, REPO)[("PR-02", issues.finding_key("PR-02", F2))]
    g.as_actor("alice").request("PATCH", f"/repos/{REPO}/issues/{k2['number']}", {"state": "closed", "state_reason": "not_planned"})
    c = issues.sync_findings(g, REPO, verdict([row(findings=[F1, F2])]), owners_file=_owners(tmp_path))
    assert c["reopened"] == 0 and g.repo(REPO)["issues"][str(k2["number"])]["state"] == "closed"


def test_finding_issue_caps_and_refusals(tmp_path):
    g = fake()
    many = [{"file": f"src/{k}.cs", "rule": "r", "message": "m"} for k in range(5)]
    c = issues.sync_findings(g, REPO, verdict([row(findings=many)]), owners_file=_owners(tmp_path), max_new=2)
    assert c["opened"] == 2 and c["waiting"] == 3
    with pytest.raises(ValueError):
        issues.sync_findings(g, REPO, verdict([row(findings=[F1])], workflow="pr-gate"))
    # A person's issue with a finding marker is not the harness's: never closed or counted.
    g2 = fake()
    g2.as_actor("mallory").request("POST", f"/repos/{REPO}/issues",
                                    {"title": "x", "body": issues.finding_marker("PR-02", issues.finding_key("PR-02", F1))})
    c = issues.sync_findings(g2, REPO, verdict([row(findings=[F1])]), owners_file=_owners(tmp_path))
    assert c["opened"] == 1 and c["kept"] == 0
    # A row with no findings that blocks gets one issue for the check; PASS and ERROR rows none.
    g3 = fake()
    c = issues.sync_findings(g3, REPO, verdict([row(cid="HX-VERSIONS", outcome="BLOCK"), row(cid="PR-06", outcome="PASS"),
                                                row(cid="PR-07", outcome="ERROR")]), owners_file=_owners(tmp_path))
    assert c["opened"] == 1


def test_cmd_finding_issues(tmp_path):
    # Its own switch (INT-A): HARNESS_FINDING_ISSUES, not the self-improvement switch.
    repo = _repo_dir(tmp_path)
    g = fake()
    g.repo(REPO)["variables"][names.VAR_FINDING_ISSUES] = "on"
    state = tmp_path / "state.json"
    state.write_text(json.dumps(g.state))
    (tmp_path / "verdict.json").write_text(json.dumps(verdict([row(findings=[F1])])))
    p = _cli(["self-improve", "finding-issues", "--verdict", str(tmp_path / "verdict.json")], state, repo,
             {names.VAR_SWITCH: "", names.VAR_FINDING_ISSUES: "on"})
    assert p.returncode == 0 and "opened 1" in p.stdout, p.stderr


# ---------------------------------------------------------------- review fixes


def test_a_heading_shaped_file_path_or_open_ai_fence_cannot_split_the_body():
    s = signal(evidence=[Evidence("", "## Category and risk", None, "x")])
    _t, body = issues.render(s, settings(), issues.IssueText(explanation="```\nunclosed fence\n## Limits"))
    assert issues.replace_sections(body, body, issues.SECTIONS) == body
    _h, secs, _tail = issues.split_sections(body)
    assert set(secs) == set(issues.SECTIONS) and "Fix attempts: 3" in secs["Limits"]
    assert "## Category and risk" in secs["Evidence"]
    what = secs["What failed or is missing"]
    assert what.count("```") % 2 == 0


def test_a_blocking_row_without_its_findings_list_closes_nothing(tmp_path):
    g = fake()
    issues.sync_findings(g, REPO, verdict([row(findings=[F1, F2])]), owners_file=_owners(tmp_path))
    c = issues.sync_findings(g, REPO, verdict([row(outcome="BLOCK", findings=[])]), owners_file=_owners(tmp_path))
    assert c["closed"] == 0 and all(i["state"] == "open" for n, i in g.repo(REPO)["issues"].items() if int(n) <= 2)
    c = issues.sync_findings(g, REPO, verdict([row(outcome="PASS", findings=[])]), owners_file=_owners(tmp_path))
    assert c["closed"] == 3      # the two findings and the check-level issue of the empty BLOCK run


def test_a_real_verdict_file_shape(tmp_path):
    from harnesslib import aggregate as A, report
    v = A.Verdict(workflow="repo-nightly", event="schedule", today="2026-12-22", exit_code=1, overall="FAIL",
                  rows=[A.Row(check_id="PR-02", name="Semgrep", owner="[Security owner]", card="code-finding", status="FAIL",
                              outcome="BLOCK", reason="findings", mode="block", findings=[F1])])
    data = json.loads(report.verdict_json(v))
    assert issues.FINDINGS_CAP == A.MAX_REPORT_FINDINGS
    g = fake()
    assert issues.sync_findings(g, REPO, data, owners_file=_owners(tmp_path))["opened"] == 1


def test_an_unassignable_owner_still_opens_the_issue(tmp_path, monkeypatch):
    g = fake()
    real = g.request

    def picky(method, path, body=None, params=None, headers=None):
        if method == "POST" and path.endswith("/issues") and (body or {}).get("assignees"):
            raise issues_gh.GitHubError(422, "Validation Failed", path)
        return real(method, path, body=body, params=params, headers=headers)
    from harnesslib.selfimprove import gh as issues_gh
    monkeypatch.setattr(g, "request", picky)
    assert issues.sync_findings(g, REPO, verdict([row(findings=[F1])]), owners_file=_owners(tmp_path))["opened"] == 1
    assert list(g.repo(REPO)["issues"].values())[0]["assignees"] == []
