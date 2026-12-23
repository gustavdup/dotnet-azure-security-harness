"""4.0.0-beta.4 group M: the "Issues" report on Harness health.

The nightly status writes one self_improve_issue row per task issue (open, or closed in the last days)
plus one marker row per listing; the audit row of a new issue carries the detector (source); the
dashboard row "Issues" reads them. Synthetic repos only (o/a)."""
from __future__ import annotations

import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

HARNESS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HARNESS / "validate" / "plants"))
import si_c1_world as W  # noqa: E402


def _load_builder():
    """The Grafana builder under its own name: another module is called build_dashboard (the HTML one)."""
    import importlib.util
    spec = importlib.util.spec_from_file_location("build_dashboard_m_issues", HARNESS / "azure" / "dashboards" / "build_dashboard.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


B = _load_builder()

from harnesslib import collect  # noqa: E402
from harnesslib.selfimprove import health, issues, model, names  # noqa: E402

NOW = datetime(2026, 12, 20, 3, 0, tzinfo=timezone.utc)
FP = "0123456789abcdef01234567"
ENV = {"GITHUB_WORKFLOW": "repo-nightly", "GITHUB_RUN_ID": "42"}


def _body(issue_only: bool = False) -> str:
    scope = names.MARK_SCOPE + "\n- Category: repo-config" + (f"\n{issues.ISSUE_ONLY_LINE}" if issue_only else "")
    return issues.assemble(names.issue_marker(FP), {issues.SECTIONS[5]: scope}, "")


def _issue(n=7, state="open", labels=(), issue_only=False, created_days=10, closed_days=None, state_reason=None):
    i = {"number": n, "state": state, "title": f"Planted task {n}", "body": _body(issue_only),
         "created_at": (NOW - timedelta(days=created_days)).strftime("%Y-%m-%dT%H:%M:%SZ"),
         "labels": [{"name": x} for x in (names.LABEL_TASK, names.category_label("repo-config"), *labels)]}
    if closed_days is not None:
        i["closed_at"] = (NOW - timedelta(days=closed_days)).strftime("%Y-%m-%dT%H:%M:%SZ")
        i["state_reason"] = state_reason or "completed"
    return i


def _row(issue):
    return health.issue_row("o/a", issue, [x["name"] for x in issue["labels"]], NOW, ENV)


# ------------------------------------------------------------------ the row


@pytest.mark.parametrize("labels,issue_only,want", [
    ((), False, "new"),
    ((names.LABEL_WAITING,), False, "waiting"),
    ((names.LABEL_WORKING,), False, "working"),
    ((names.LABEL_NEEDS_HUMAN,), False, "stopped"),
    ((names.LABEL_NEEDS_HUMAN,), True, "needs-person"),
])
def test_an_open_issue_gets_its_state_from_labels_and_body(labels, issue_only, want):
    r = _row(_issue(labels=labels, issue_only=issue_only))
    assert r["RecordType"] == names.RECORD_ISSUE == collect.SI_ISSUE
    assert r["stage"] == want and r["issue_number"] == 7 and r["category"] == "repo-config"
    assert r["mode"] == ("issue-only" if issue_only else "agent") and r["dedup_key"] == FP
    assert r["opened_at"] == "2026-12-10T03:00:00Z" and r["age_days"] == 10 and r["reason"] == ""
    assert r["repo"] == "o/a" and r["run_id"] == "42" and "state" not in r


def test_a_recently_closed_issue_keeps_a_row_with_its_reason_and_an_old_one_none():
    assert _row(_issue(state="closed", closed_days=2))["stage"] == "closed"
    assert _row(_issue(state="closed", closed_days=2))["reason"] == "completed"
    snoozed = _row(_issue(state="closed", labels=(names.LABEL_SNOOZE,), closed_days=1, state_reason="not_planned"))
    assert (snoozed["stage"], snoozed["reason"]) == ("snoozed", "not_planned")
    assert _row(_issue(state="closed", labels=(names.LABEL_WONTFIX,), closed_days=1))["stage"] == "dismissed"
    assert _row(_issue(state="closed", closed_days=health.ISSUE_CLOSED_DAYS + 1)) is None
    assert _row(_issue(state="closed")) is None          # no closed_at: never guessed


def test_issue_rows_pass_the_sender_and_use_only_columns_the_table_has():
    rows = [_row(_issue(labels=(names.LABEL_WAITING,))),
            collect.si_row(names.RECORD_ISSUE, repo="o/a", stage="snapshot", row_count=1)]
    got, dropped = collect.si_rows_from([{"row": {"RecordType": names.RECORD_STATUS, "repo": "o/a"}, "rows": rows}])
    assert dropped == 0 and [r["RecordType"] for r in got] == [names.RECORD_STATUS, names.RECORD_ISSUE, names.RECORD_ISSUE]
    with pytest.raises(ValueError):
        collect.si_row(names.RECORD_ISSUE, repo="o/a", stage="open")       # not a known state
    with pytest.raises(ValueError):
        collect.si_row(names.RECORD_ISSUE, repo="o/a", stage="new", state="Open")   # never the alert state column
    import re
    src = (HARNESS / "azure" / "core" / "results.bicep").read_text()
    cols = set(re.findall(r"\{ name: '(\w+)', type: '\w+' \}", src))
    from harnesslib.notify import AZURE_COLUMN_RENAMES
    for c in collect.SI_COLUMNS[collect.SI_ISSUE]:
        assert AZURE_COLUMN_RENAMES.get(c, c) in cols, c
    assert "source" in collect.SI_COLUMNS[collect.SI_EVENT] and "source" in cols
    assert collect.SI_SCHEMA == 4       # no new column: schema 4 workspaces take these rows as they are


# ------------------------------------------------------------------ the nightly status


@pytest.fixture
def world(monkeypatch, tmp_path):
    w = W.World()
    state = tmp_path / "state.json"
    w.fake.path = state
    w.fake.save()
    (tmp_path / ".harness").mkdir()
    (tmp_path / ".harness" / "self-improve.yml").write_text("enabled: true\nprovider: fake\n")
    monkeypatch.chdir(tmp_path)
    for k, v in {"HARNESS_SI_FAKEGH": str(state), "GITHUB_REPOSITORY": W.REPO, names.VAR_SWITCH: "on",
                 "HARNESS_RESULTS_DIR": str(tmp_path / "results"), "GITHUB_RUN_ID": "77"}.items():
        monkeypatch.setenv(k, v)
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    return w, tmp_path


def test_status_writes_one_row_per_open_issue_and_a_marker_that_si_send_reads(world):
    w, tmp = world
    a = w.task_issue("repo-config")
    b = w.task_issue("dependency-fix")
    w.label(b, names.LABEL_WAITING, by=W.HARNESS)
    w.fake.save()
    assert health.cmd_status(SimpleNamespace(json=False, out=str(tmp / "s.json"))) == 0
    s = json.loads((tmp / "s.json").read_text())
    issue_rows = [r for r in s["rows"] if r.get("stage") != "snapshot"]
    assert {(r["issue_number"], r["stage"]) for r in issue_rows} == {(a, "new"), (b, "waiting")}
    marker = [r for r in s["rows"] if r.get("stage") == "snapshot"]
    assert len(marker) == 1 and marker[0]["row_count"] == 2 and marker[0]["run_id"] == "77"
    rows, dropped = collect.read_si_rows([tmp / "s.json"])
    assert dropped == 0 and sorted(r["RecordType"] for r in rows) == sorted(
        [names.RECORD_STATUS] + [names.RECORD_ISSUE] * 3)


def test_status_with_no_open_issue_still_sends_the_marker(world):
    w, tmp = world
    assert health.cmd_status(SimpleNamespace(json=False, out=str(tmp / "s.json"))) == 0
    s = json.loads((tmp / "s.json").read_text())
    assert [(r["stage"], r["row_count"]) for r in s["rows"]] == [("snapshot", 0)]


def test_status_without_github_sends_no_issue_rows(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    for k in ("HARNESS_SI_FAKEGH", "GITHUB_REPOSITORY", "GH_API_TOKEN"):
        monkeypatch.delenv(k, raising=False)
    assert health.cmd_status(SimpleNamespace(json=False, out=str(tmp_path / "s.json"))) == 0
    assert json.loads((tmp_path / "s.json").read_text())["rows"] == []


def test_the_new_issue_audit_row_names_its_detector(monkeypatch, tmp_path):
    out = tmp_path / "rows.jsonl"
    monkeypatch.setenv("HARNESS_SI_EVENTS", str(out))
    r = issues.audit(stage="issue", outcome="ok", issue_number=3, category="repo-config", repo="o/a", source="coverage")
    assert r["source"] == "coverage" and json.loads(out.read_text())["source"] == "coverage"
    src = (HARNESS / "lib" / "harnesslib" / "selfimprove" / "issues.py").read_text()
    assert "source=signal.kind" in src


def test_the_nightly_status_step_knows_the_harness_app_login():
    """Issues the harness App opened count as task issues only with HARNESS_SI_WRITER_LOGINS."""
    import yaml
    wf = yaml.safe_load((HARNESS.parent / ".github" / "workflows" / "repo-nightly.yml").read_text())
    steps = [s for j in wf["jobs"].values() for s in j.get("steps", [])
             if "self-improve status --json" in str(s.get("run", ""))]
    assert steps and all("HARNESS_SI_WRITER_LOGINS" in s.get("env", {}) for s in steps)


# ------------------------------------------------------------------ the dashboard row

def _issue_panels():
    dash = B.build("health")
    rows = [p for p in dash["panels"] if p["type"] == "row"]
    titles = [p["title"] for p in rows]
    start = next(p["gridPos"]["y"] for p in rows if p["title"] == "Issues")
    end = next(p["gridPos"]["y"] for p in rows if p["title"] == titles[titles.index("Issues") + 1])
    return [p for p in dash["panels"] if p["type"] != "row" and start < p["gridPos"]["y"] < end]


WANT = {
    "Open harness issues by state and category", "Per repo: open, oldest, need a person",
    "Issues that need a person, and why", "Issues opened and closed per week", "Agent pull request outcomes per week",
    "Agent pull requests: merged, rejected, rolled back", "Attempts, AI review rounds and spend per task",
    "Issue-only items routed to a person, by kind", "Open harness issues (oldest first)",
}


def test_harness_health_has_the_issues_row_with_every_panel_described():
    panels = _issue_panels()
    assert {p["title"] for p in panels if p["type"] != "text"} == WANT
    for p in panels:
        if p["type"] == "text":
            continue
        assert len(p["description"]) > 60, p["title"]


def test_issue_and_pull_request_numbers_link_to_github():
    links = {}
    for p in _issue_panels():
        for o in p.get("fieldConfig", {}).get("overrides", []):
            for prop in o["properties"]:
                if prop["id"] == "links" and prop["value"]:
                    links.setdefault(p["title"], set()).add(o["matcher"]["options"])
    for title in ("Issues that need a person, and why", "Open harness issues (oldest first)",
                  "Attempts, AI review rounds and spend per task"):
        assert "Issue" in links[title], title
    assert {"PR", "Issue"} <= links["Agent pull requests: merged, rejected, rolled back"]
    assert '"/issues/"' in B.ISSUE_URL and '"/pull/"' in B.PR_URL


def test_issue_queries_pass_the_offline_check_and_read_the_right_rows():
    qs = {t: q for k, t, _, q in B.queries() if k == "health" and t in WANT}
    assert set(qs) == WANT
    for t, q in qs.items():
        assert B.lint(q) == [], t
    now = qs["Issues that need a person, and why"]
    assert 'RecordType == "self_improve_issue"' in now and 'stage == "snapshot"' in now
    assert "join kind=inner (newest | project repo, run_id) on repo, run_id" in now     # only the newest listing is "now"
    assert 'reason == "opened"' in qs["Issues opened and closed per week"]            # not every issue-stage row
    outcomes = qs["Agent pull requests: merged, rejected, rolled back"]
    assert 'reason == "rollback"' in outcomes and 'reason startswith "reject:"' in outcomes
    assert "case(RolledBack > 0" in outcomes                                          # rolled back wins over merged


def test_every_wait_and_stop_reason_and_every_detector_has_plain_words():
    for r in list(model.WaitReason) + list(model.StopReason):
        assert r.value in B.REASON_WORDS, r.value
    for k in model.SignalKind:
        assert k.value in B.KIND_WORDS, k.value
    assert B.KIND_WORDS["missed-secret"] == "missed secret"      # reserved for the missed-secret detector
    for word in B.NEED_A_PERSON + ("new", "working", "merged", "rejected", "rolled back", "changes requested"):
        assert word in B.STATUS_COLOURS, word


def test_the_issue_row_states_match_the_dashboard():
    """Every state the status writes is one the dashboard reads, and back."""
    q = next(q for k, t, _, q in B.queries() if t == "Open harness issues (oldest first)")
    for s in collect.SI_ISSUE_STATES:
        assert f'"{s}"' in q, s
