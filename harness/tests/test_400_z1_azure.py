"""4.0.0 group Z1: the self-improvement rows in Azure (plan 4.7 and 3.9).

- collect.py: the sender (`python -m harnesslib.collect si-send`) re-validates every row with si_row,
  accepts what the producers write (JSON lines, a JSON object with row or rows), refuses a workspace
  below schema 4 by name, and the drill row (SI-5) has its own type.
- core/results.bicep: every SI column, schema 4.
- github/alerts.bicep: SI-1 to SI-5 read only the self-improvement rows, with the reason lists of
  selfimprove/model.py; their alert-routes.yml items are notify by default.
- dashboards: the Self-improvement row of Harness health.
- live checks (written, run against Azure only by azure.sh/T4): rules_kql.py SI plants and
  panel_queries.py --si-plants, checked here offline (substitution, columns, print mode)."""
from __future__ import annotations

import importlib.util
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

from harnesslib import collect as C
from harnesslib import notify as N
from harnesslib.selfimprove import model, names

HARNESS = Path(__file__).resolve().parents[1]
ROOT = HARNESS.parent
AZURE = HARNESS / "azure"
LIVE = HARNESS / "validate" / "live"
GITHUB_ALERTS = (AZURE / "github" / "alerts.bicep").read_text()
RESULTS = (AZURE / "core" / "results.bicep").read_text()
SI_TYPES = (C.SI_EVENT, C.SI_STATUS)
# SI-5 reads the scheduled drills workflow's notify rows (group R1), not a self-improvement row type.
DRILL_RULE = "si5-drill-not-blocked"


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


K = _load("rules_kql_z1", LIVE / "rules_kql.py")
PQ = _load("panel_queries_z1", LIVE / "panel_queries.py")
B = _load("build_dashboard_z1", AZURE / "dashboards" / "build_dashboard.py")
PL = _load("paging_levels_z1", AZURE / "lib" / "paging_levels.py")


def _columns() -> dict[str, str]:
    body = RESULTS.split("var columns = [")[1].split("\n]")[0]
    pairs = re.findall(r"\{ name: '(\w+)', type: '(\w+)' \}", body)
    assert len(pairs) == len({n for n, _ in pairs}), "a column is declared twice"
    return dict(pairs)


def _azure_name(col: str) -> str:
    return N.AZURE_COLUMN_RENAMES.get(col, col)


def _rule(suffix: str) -> str:
    m = re.search(rf"suffix: '{suffix}'(.*?)\n  }}", GITHUB_ALERTS, re.S)
    assert m, suffix
    return m.group(1)


SI_RULES = {"si1-guard-violation": "SI-1", "si2-misuse": "SI-2", "si3-cap-reached": "SI-3", "si3-stops-this-week": "SI-3",
            "si4-weekly-run-missed": "SI-4", "si5-drill-not-blocked": "SI-5"}


# ------------------------------------------------------------------------------------------- rows and sender

def test_rows_from_every_producer_shape_are_rebuilt_with_si_row():
    event = C.si_row(C.SI_EVENT, repo="o/a", stage="stop", outcome="stopped", reason="limit_budget", issue_number=4)
    status = C.si_row(C.SI_STATUS, repo="o/a", switch="on", open_tasks=1, spend_day_usd=0.5)
    rows, dropped = C.si_rows_from([
        event,                                               # a JSON line (C1 --rows, C2 HARNESS_SI_EVENTS)
        {"started": True, "row": status},                    # A3 assign --out, C1 status --json
        {"rows": [event, "not a row"]},                      # a JSON object with rows
        {**event, "TimeGenerated": "2026-01-01T00:00:00Z"},  # the sink sets the time, never the producer
    ])
    assert rows == [event, status, event, event] and dropped == 1
    assert C.si_rows_from([{"version": 1, "role": "plan", "text": "x"}]) == ([], 0)    # a role answer: not a row file


@pytest.mark.parametrize("bad", [
    {"RecordType": "security_pr", "repo": "o/a"},                               # a collector type
    {"RecordType": "alert", "route": "page", "status": "FAIL"},                 # could page: never through here
    {"RecordType": C.SI_EVENT, "stage": "start", "due": "2026-01-01"},          # due would reach the overdue rules
    {"RecordType": C.SI_EVENT, "stage": "later"},
    {"RecordType": C.SI_STATUS, "open_tasks": "3"},
    {"RecordType": "self_improve_drill", "outcome": "blocked"},               # not a self-improvement row type
    ["not", "a", "row"],
])
def test_a_row_that_is_not_a_valid_si_row_is_dropped(bad):
    assert C.si_rows_from([bad]) == ([], 1)


def test_si5_reads_only_the_drills_workflows_not_blocked_rows():
    """R1's contract: one notify row per drill, source drill, check_id DRILL-<id>; only not_blocked is FAIL
    with severity high. Every column SI-5 reads or shows is a HarnessResults_CL column after notify's renames."""
    r = _rule(DRILL_RULE)
    assert "item: 'SI-5'" in r and "deploy: true" in r and "dimension: 'Slot'" in r and "${fresh}" in r
    q = re.search(r"query: '(.*)'\n", r).group(1)
    assert 'RecordType == "alert" and source == "drill" and status == "FAIL" and severity == "high"' in q
    used = set(re.findall(r"\b([a-z_]+)\b", q.split("| project", 1)[1].replace(",", " ")))
    cols = set(_columns())
    assert used <= cols and "alert_title" in used and "title" not in used, used - cols
    for c in ("source", "status", "severity", "check_id", "component_id"):
        assert c in cols and c not in N.AZURE_COLUMN_RENAMES
    row = K.drill_row("D05", "FAIL", "high", "not_blocked")
    assert set(row) <= cols and row["alert_title"] and "title" not in row
    DJ = _load("drill_judge_z1", LIVE / "drill_judge.py")      # the drills group's row builder
    assert DJ.PAYLOAD_SOURCE == "drill"
    assert [o for o, sev in DJ.SEVERITY.items() if sev == "high"] == ["not_blocked"]
    assert DJ.OUTCOME_STATUS["not_blocked"] == "FAIL"


def test_read_si_rows_reads_json_lines_and_json_documents(tmp_path):
    ev = C.si_row(C.SI_EVENT, repo="o/a", stage="issue", outcome="ok")
    (tmp_path / "rows.jsonl").write_text(json.dumps(ev) + "\n\n" + json.dumps(ev) + "\n{broken\n")
    (tmp_path / "status.json").write_text(json.dumps({"switch": "off", "row": C.si_row(C.SI_STATUS, repo="o/a", switch="off")}))
    rows, dropped = C.read_si_rows([tmp_path / "rows.jsonl", tmp_path / "status.json"])
    assert [r["RecordType"] for r in rows] == [C.SI_EVENT, C.SI_EVENT, C.SI_STATUS] and dropped == 1


AZ = {"AZURE_MONITOR_DCR_ENDPOINT": "https://dce.example", "AZURE_MONITOR_DCR_ID": "dcr-1", "AZURE_MONITOR_TOKEN": "t",
      "GITHUB_EVENT_NAME": "workflow_run"}


def test_send_needs_schema_4_and_renames_switch():
    rows = [C.si_row(C.SI_STATUS, repo="o/a", switch="on", spend_month_usd=1.25)]
    posted = []

    def poster(url, body, headers=None):
        posted.append(body)
        return 204

    code, msg = C.si_send(rows, {**AZ, "HARNESS_AZURE_SCHEMA": "3"}, poster=poster)
    assert code == 2 and "HARNESS_AZURE_SCHEMA is 3, these rows need 4" in msg and not posted
    code, msg = C.si_send(rows, {**AZ, "HARNESS_AZURE_SCHEMA": "4"}, poster=poster)
    assert code == 0 and "sent 1" in msg
    sent = posted[0] if isinstance(posted[0], list) else json.loads(posted[0])
    assert sent[0]["switch_state"] == "on" and "switch" not in sent[0] and sent[0]["spend_month_usd"] == 1.25
    assert sent[0]["RecordType"] == "self_improve_status" and "TimeGenerated" in sent[0]


def test_send_without_azure_is_a_note_and_a_bad_row_is_a_failure():
    rows = [C.si_row(C.SI_EVENT, repo="o/a", stage="issue")]
    assert C.si_send(rows, {"GITHUB_EVENT_NAME": "schedule"})[0] == 0
    assert C.si_send([], {})[0] == 0
    code, msg = C.si_send(rows, {"GITHUB_EVENT_NAME": "schedule"}, dropped=2)
    assert code == 2 and "2 row(s) not valid" in msg
    assert C.si_send(rows, {**AZ, "GITHUB_EVENT_NAME": "pull_request", "HARNESS_AZURE_SCHEMA": "4"})[0] == 0   # never from a PR


def test_si_send_command(tmp_path):
    d = tmp_path / "rows"
    d.mkdir()
    (d / "a.jsonl").write_text(json.dumps(C.si_row(C.SI_EVENT, repo="o/a", stage="start", outcome="ok")) + "\n")
    env = {"PATH": "/usr/bin:/bin", "PYTHONPATH": str(HARNESS / "lib"), "GITHUB_EVENT_NAME": "schedule"}
    p = subprocess.run([sys.executable, "-m", "harnesslib.collect", "si-send", "--rows", str(d), str(tmp_path / "missing.jsonl")],
                       capture_output=True, text=True, env=env)
    assert p.returncode == 0 and "Azure Monitor" in p.stdout, p.stdout + p.stderr


# ------------------------------------------------------------------------------------------- results.bicep

def test_results_bicep_has_every_si_column_at_schema_4():
    cols = _columns()
    want = {"real": "real", str: "string", int: "int", bool: "boolean"}
    for rt in SI_TYPES:
        for col, t in C.SI_COLUMNS[rt].items():
            name = _azure_name(col)
            assert name in cols, f"{rt}.{col} ({name}) is not a HarnessResults_CL column"
            assert cols[name] == want[t], (rt, col, cols[name])
    for col in C.SI_NEW_COLUMNS:
        assert _azure_name(col) in cols
    assert "switch" not in cols and C.SI_SCHEMA == 4
    assert f"output schemaVersion int = {C.SI_SCHEMA}" in RESULTS
    assert N.MIN_SCHEMA <= C.SI_SCHEMA


def test_the_bicep_files_build():
    import shutil
    if not shutil.which("az"):
        pytest.skip("az not installed (CI builds every Bicep file in its own job)")
    for f in (AZURE / "core" / "results.bicep", AZURE / "github" / "alerts.bicep"):
        p = subprocess.run(["az", "bicep", "build", "--file", str(f), "--stdout"], capture_output=True, text=True)
        if p.returncode != 0 and "bicep" in p.stderr.lower() and "install" in p.stderr.lower():
            pytest.skip("bicep CLI not installed")
        assert p.returncode == 0, p.stderr


# ------------------------------------------------------------------------------------------- the rules

def _bicep_list(var: str) -> tuple[str, ...]:
    return tuple(re.findall(r'"([a-z_]+)"', re.search(rf"^var {var} = '(.*)'$", GITHUB_ALERTS, re.M).group(1)))


def test_the_reason_lists_are_the_model_reasons():
    stops = {r.value for r in model.StopReason}
    waits = {r.value for r in model.WaitReason}
    assert set(_bicep_list("siCapStops")) == {s for s in stops if s.startswith(("limit_", "spend_"))}
    assert set(_bicep_list("siCapWaits")) == {w for w in waits if w.startswith(("auto_starts_", "open_agent_prs", "spend_"))}
    assert set(_bicep_list("siGuardReasons")) == {"protected_path", "check_weakened", "patch_refused"}
    assert set(_bicep_list("siGuardReasons")) <= stops and {"protected_path", "check_weakened"} <= set(model.BOTPR_REASONS)
    assert _bicep_list("siCapStops") == B.SI_CAP_STOPS and _bicep_list("siCapWaits") == B.SI_CAP_WAITS
    assert re.search(r"^var siRunMaxDays = 8$", GITHUB_ALERTS, re.M)


@pytest.mark.parametrize("suffix,item", sorted(SI_RULES.items()))
def test_each_si_rule_reads_only_self_improvement_rows(suffix, item):
    r = _rule(suffix)
    assert f"item: '{item}'" in r and "deploy: true" in r
    q = re.search(r"query: '(.*)'\n", r).group(1)
    types = set(re.findall(r'RecordType == "(\w+)"', q))
    if suffix == DRILL_RULE:
        assert types == {"alert"}
    else:
        assert types and types <= set(SI_TYPES), types
    for untrusted in ("pr_run", "pr_check", "route", "due"):
        assert untrusted not in q, (suffix, untrusted)
    if "dimension: 'repo'" in r:       # the status-row rules: one alert per repo, resolved by itself, hourly
        assert "dimension: 'repo'" in r and "frequency: 'PT1H'" in r and "window: 'P2D'" in r
        assert 'RecordType == "self_improve_status"' in q and q.endswith("| extend TimeGenerated = now()")
    else:                              # the event rules: each ingestion slot with rows, once (4.0.0-beta.5)
        assert "${fresh}" in q and "window: 'PT3H'" in r and "frequency: freq" in r
        assert "stateful: true" in r and "dimension: 'Slot'" in r and "Slot" in q.split("| project", 1)[1]


def test_every_si_rule_is_listed_for_setup_and_status():
    q = json.loads((AZURE / "setup-questions.json").read_text())
    assert set(SI_RULES) <= set(q["rules"]["github"])
    for suffix, item in SI_RULES.items():
        assert PL.RULE_ITEMS[suffix] == item


@pytest.mark.parametrize("path", [HARNESS / "config" / "alert-routes.yml", HARNESS / "templates" / "settings" / "alert-routes.yml"])
def test_si_items_notify_by_default(path):
    doc = PL.load(path)
    ids = {e["id"] for e in doc["not_wake_up"]}
    assert {"SI-1", "SI-2", "SI-3", "SI-4", "SI-5"} <= ids
    assert not {"SI-1", "SI-2", "SI-3", "SI-4", "SI-5"} & {e["id"] for e in doc["wake_up"]}
    assert all(PL.levels(doc).get(i) is None for i in ids if i.startswith("SI-"))   # notify: not in the page map


def test_si5_pages_when_the_team_moves_it_to_wake_up(tmp_path):
    base = (HARNESS / "config" / "alert-routes.yml").read_text()
    line = next(x for x in base.splitlines() if x.startswith("  - { id: SI-5,"))
    f = tmp_path / "alert-routes.yml"
    f.write_text(base.replace(line + "\n", "").replace("\nnot_wake_up:", "\n  - id: SI-5\n    level: call\n\nnot_wake_up:", 1))
    assert PL.problems(PL.load(f)) == [] and PL.levels(PL.load(f))["SI-5"] == "call"


def test_rules_kql_substitutes_the_si_rules_and_plants_use_real_columns():
    t = K.Tree(str(ROOT), "ws", "sub", ["o/a"], [])
    for suffix in SI_RULES:
        assert t.origin[suffix] == "github/alerts.bicep"
        assert "${" not in t.rules[suffix]
    assert "now() - 8d" in t.rules["si4-weekly-run-missed"] and "TimeGenerated > ago(120m) and bin(TimeGenerated, 15m) + 15m <= ago(5m)" in t.rules["si1-guard-violation"]
    cols = dict(t.cols)
    shim = t.shim([{"RecordType": C.SI_EVENT, "spend_usd": 0.5, "effort_honoured": False, "stage": "stop"}])
    assert "spend_usd:real" in shim and "real(0.5)" in shim and "effort_honoured:bool" in shim
    plants = K.si_plants()
    names_ = [p[0] for p in plants]
    assert {p[1] for p in plants} == set(SI_RULES)
    for rule in SI_RULES:                    # a plant and a control per rule
        assert any(p[1] == rule and p[3] for p in plants) and any(p[1] == rule and not p[3] for p in plants), rule
    assert len(names_) == len(set(names_))
    for _, _, rows, _, _ in plants:
        for r in rows:
            assert set(r) <= set(cols), set(r) - set(cols)
            back = {({v: k for k, v in N.AZURE_COLUMN_RENAMES.items()}.get(k, k)): v for k, v in r.items()
                    if k not in ("TimeGenerated", "RecordType")}
            if r["RecordType"] in SI_TYPES:
                C.si_row(r["RecordType"], **back)    # a plant is a row the harness could send
            else:                                    # SI-5: a drills workflow notify row
                assert r["source"] == "drill" and r["check_id"].startswith("DRILL-") and r["RecordType"] in ("alert", "result")
    text = (LIVE / "rules_kql.py").read_text()
    assert "for plant in si_plants():" in text


# ------------------------------------------------------------------------------------------- the dashboard

HEALTH = json.loads((AZURE / "dashboards" / "health.json").read_text())


def _si_panels(row_title: str = "Self-improvement"):
    rows = [p for p in HEALTH["panels"] if p["type"] == "row"]
    titles = [r["title"] for r in rows]
    assert row_title in titles
    i = HEALTH["panels"].index(next(r for r in rows if r["title"] == row_title))
    out = []
    for p in HEALTH["panels"][i + 1:]:
        if p["type"] == "row":
            break
        out.append(p)
    return out


def test_harness_health_has_the_self_improvement_row():
    panels = _si_panels()
    titles = {p["title"] for p in panels}
    assert set(PQ.SI_CHECKS) <= titles | {p["title"] for p in _si_panels("Issues")}     # beta.4: the Issues row too
    queries = " ".join(t["azureLogAnalytics"]["query"] for p in panels for t in p.get("targets", []))
    for want in ("switch_state", "snoozed", "dismissed", "spend_month_usd", "attempt", '"merged"', '"rejected"',
                 'source == "drill"', 'stage in ("snooze", "dismiss")', "open_agent_prs", "auto_starts_today"):
        assert want in queries, want
    assert B.SI_LABEL == names.LABEL_TASK


def test_si_panel_columns_exist_in_results_bicep():
    cols = set(_columns())
    si_cols = {_azure_name(c) for rt in SI_TYPES for c in C.SI_COLUMNS[rt]}
    for p in _si_panels():
        for t in p.get("targets", []):
            q = t["azureLogAnalytics"]["query"]
            used = set(re.findall(r"\b([a-z][a-z0-9_]*)\b", q)) & si_cols
            assert used <= cols


def test_the_dashboards_stay_under_the_size_limits():
    compact = json.dumps(HEALTH, separators=(",", ":"), ensure_ascii=False)
    assert len(compact) < 500_000, len(compact)        # passed as a parameter (G10), far from the 4 MB request limit
    errs = [(t, e) for key, t, kind, q in B.queries() if key == "health" for e in B.lint(q)]
    assert errs == []


def test_health_json_is_generated():
    assert json.loads(json.dumps(B.build("health"))) == HEALTH


def test_panel_queries_si_plants_print_offline():
    p = subprocess.run([sys.executable, str(LIVE / "panel_queries.py"), "--print-si"], capture_output=True, text=True)
    assert p.returncode == 0, p.stderr
    for title in PQ.SI_CHECKS:
        assert f"// {title}:" in p.stdout
    assert p.stdout.count("let HarnessResults_CL = datatable(") == len(PQ.SI_CHECKS)
    assert "$__" not in p.stdout
    for r in PQ.si_rows():
        assert set(r) <= set(_columns())
