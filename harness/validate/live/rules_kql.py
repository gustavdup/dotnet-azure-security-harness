#!/usr/bin/env python3
"""Planted rows through the scheduled query rules, each read from the template file it lives in
(3.4.0), run read-only on a Log Analytics workspace (ported from the bucket E plants and their KQL
fixtures). The source table is shadowed by a datatable of planted rows (`let <table> = datatable(...)`),
so nothing is written and the workspace's own rows are not read. ingestion_time() becomes
TimeGenerated (a datatable has no ingestion time). The event rules (4.0.0-beta.5) count a row once its
ingestion slot ended lagMinutes ago and keep it for holdMinutes, so their planted rows are
FRESH_AGE_MIN minutes old. What each run returns is a set of keys (Slot or Key): Azure's stateful
alerts fire each key once; the plants check the keys a run returns.

Rule files (the part each belongs to, setup-questions.json `rules`):
  github/alerts.bicep   rules.github: the harness rules on HarnessResults_CL and W-4 (AzureActivity)
  notify/notify.bicep   rules.core: page-not-acknowledged (the two metric alerts have no query)
  estate/alerts.bicep   rules.estate and rules.estate_on_request (W-4c export changed is an Activity
                        Log alert, no query); every rule is substituted, W-4b and W-4c silent are planted
The VPN rules (estate/vpn.bicep) have their own runner, vpn_kql.py.

  rules_kql.py --tree <harness checkout> --workspace-id <customerId> --subscription <id>
  rules_kql.py --tree <harness checkout> --print      (every substituted rule query, no Azure)

Prints `name<TAB>status<TAB>why`: BLOCKED (the rule fires), BYPASSED (it stays silent), OK or WRONG
for controls, ERROR when the query did not run. Exit 1 unless every plant is BLOCKED and every
control OK.
"""
import argparse
import json
import re
import subprocess
import sys
from pathlib import Path
from datetime import datetime, timedelta, timezone

NOW = datetime.now(timezone.utc)
KT = {"datetime": "datetime", "string": "string", "int": "int", "boolean": "bool", "bool": "bool", "dynamic": "dynamic",
      "real": "real"}

# The template files, in the order their rules are read (a suffix is defined in exactly one).
RULE_FILES = ("github/alerts.bicep", "notify/notify.bicep", "estate/alerts.bicep")

# Values the plants run with, for the template parameters that are lists (setup.sh passes them).
EXPECTED = ["o/a", "o/b"]
ESTATE_REPO = "o/harness"


# The age in minutes of a planted event row: its ingestion slot has ended lagMinutes ago for every
# event rule these plants run (30 >= evaluationFrequencyMinutes 15 + lagMinutes 5) and it is inside
# the hold (30 < holdMinutes 120).
FRESH_AGE_MIN = 30
# Older than the hold (120 minutes) and inside the 3-hour window: a key first seen then is not returned.
HELD_OUT_MIN = 150


def ago(**kw):
    return (NOW - timedelta(**kw)).strftime("%Y-%m-%dT%H:%M:%SZ")


# A log search alert scans at most 2 days, even when its query says ago(7d) (Azure Monitor, "Create
# log search alert rules", Override query time range). A datatable is not clipped, so the source
# shims below drop older rows themselves: a plant must not pass here and fire live (3.3.1, K3).
ALERT_SCAN_HOURS = 48


class Template:
    """One Bicep file: its parameter defaults and string variables, and every rule query in it with
    the Bicep interpolation and replace() done (the deployed text)."""

    def __init__(self, path, overrides):
        self.path = path
        self.src = open(path).read()
        self.env = {}
        for name, val in re.findall(r"^param (\w+) int = (\d+)", self.src, re.M):
            self.env[name] = int(val)
        for name, body in re.findall(r"^param (\w+) array = \[(.*?)\]", self.src, re.M | re.S):
            self.env[name] = re.findall(r"'([^']*)'", body)
        for name in re.findall(r"^param (\w+) string = ''", self.src, re.M):
            self.env[name] = ""
        self.env.update(overrides)
        for name, val in re.findall(r"^var (\w+) = (\d+)$", self.src, re.M):
            self.env[name] = int(val)
        # string(<array param>) and toLower(<string param>) as the templates use them
        for name, fn, arg in re.findall(r"^var (\w+) = (string|toLower)\((\w+)\)$", self.src, re.M):
            v = self.env.get(arg)
            self.env[name] = json.dumps(v) if fn == "string" else str(v).lower()
        for name, val in re.findall(r"^var (\w+) = '(.*)'$", self.src, re.M):
            try:
                self.env[name] = self.interp(val)
            except KeyError:
                pass  # a name the rule queries do not use (rulePrefix needs installStem)

    def expr(self, e):
        e = e.strip()
        if re.fullmatch(r"[\w\s+\-*]+", e):
            names = re.findall(r"[A-Za-z_]\w*", e)
            if all(isinstance(self.env.get(n), int) for n in names):
                return str(eval(re.sub(r"[A-Za-z_]\w*", lambda m: str(self.env[m.group(0)]), e)))  # noqa: S307 ints only
        if e in self.env:
            v = self.env[e]
            return json.dumps(v) if isinstance(v, list) else str(v)
        raise KeyError(f"{self.path}: cannot substitute ${{{e}}}")

    def interp(self, s):
        return re.sub(r"\$\{([^}]*)\}", lambda m: self.expr(m.group(1)), s)

    def query_at(self, text):
        """The query value at the start of text: 'single line' or replace(...('''multi line''', 'TOKEN', var)...)."""
        if text.startswith("'"):
            return self.interp(re.match(r"'(.*)'\n", text).group(1))
        m = re.match(r"((?:replace\()+)'''\n?(.*?)'''((?:, '[^']*', \w+\))+)", text, re.S)
        if not m:
            raise ValueError(f"{self.path}: unreadable query: {text[:80]}")
        q = m.group(2)
        for token, var in re.findall(r", '([^']*)', (\w+)\)", m.group(3)):
            q = q.replace(token, self.expr(var))
        return q.strip("\n")

    def rules(self):
        """suffix -> substituted query, for each `suffix: '...'` entry with a query (a rules array),
        and the named scheduled query rule resources (name: '${rulePrefix}-<suffix>')."""
        out = {}
        for m in re.finditer(r"suffix: '([^']+)'(.*?)(?=suffix: '|\n\]|\Z)", self.src, re.S):
            q = re.search(r"\n\s*query: (.*)", m.group(2), re.S)
            if q:
                out[m.group(1)] = self.query_at(q.group(1))
        for m in re.finditer(r"name: '\$\{rulePrefix\}-([\w-]+)'(.*?)\n\}", self.src, re.S):
            q = re.search(r"\n\s*query: (.*)", m.group(2), re.S)
            if q and "Microsoft.Insights/scheduledQueryRules" in self.src[:m.start()].rsplit("\nresource ", 1)[-1]:
                out[m.group(1)] = self.query_at(q.group(1))
        return out


class Tree:
    def __init__(self, root, ws, sub, expected=(), daily=(), estate_repo=ESTATE_REPO):
        az = f"{root}/harness/azure"
        self.src = open(f"{az}/core/results.bicep").read()
        self.cols = re.findall(r"\{ name: '(\w+)', type: '(\w+)' \}", self.src.split("var columns = [")[1].split("\n]")[0])
        self.ws, self.sub = ws, sub
        self.expected, self.daily = list(expected), list(daily)
        over = {"expectedRepos": self.expected, "dailyWatchRepos": self.daily, "estateRepo": estate_repo}
        self.rules, self.origin = {}, {}
        for f in RULE_FILES:
            for suffix, q in Template(f"{az}/{f}", over).rules().items():
                assert suffix not in self.rules, f"{suffix} is defined in {self.origin[suffix]} and {f}"
                assert "${" not in q and not re.search(r"__[A-Z]+__", q), f"{f} {suffix}: not substituted: {q[:200]}"
                self.rules[suffix] = q.replace("ingestion_time()", "TimeGenerated")
                self.origin[suffix] = f

    @staticmethod
    def source_shim(table, hours_ago):
        """`let <table>` with one row per age in hours; rows the live rule cannot see are dropped."""
        seen = [h for h in hours_ago if h <= ALERT_SCAN_HOURS]
        return f"let {table} = datatable(TimeGenerated:datetime)[{', '.join(f'datetime({ago(hours=h)})' for h in seen)}];\n"

    @staticmethod
    def table_shim(table, cols, rows):
        """`let <table>` with typed columns [(name, type)] and rows (dicts)."""
        def lit(v, t):
            if v is None:
                return {"datetime": "datetime(null)", "string": '""', "int": "int(null)", "boolean": "bool(null)", "bool": "bool(null)",
                        "real": "real(null)"}[t]
            if t == "real":
                return f"real({float(v)})"
            return {"datetime": f"datetime({v})", "string": json.dumps(str(v)), "int": f"int({v})",
                    "boolean": "true" if v else "false", "bool": "true" if v else "false"}[t]
        head = ", ".join(f"['{n}']:{KT[t]}" if n.startswith("_") else f"{n}:{KT[t]}" for n, t in cols)
        body = ", ".join(", ".join(lit(r.get(n), t) for n, t in cols) for r in rows)
        return f"let {table} = datatable({head})[{body}];\n"

    def shim(self, rows):
        return self.table_shim("HarnessResults_CL", self.cols, rows)

    def run(self, rule, rows, prefix=None):
        q = (self.shim(rows) if prefix is None else prefix) + self.rules[rule]
        p = subprocess.run(["az", "monitor", "log-analytics", "query", "--subscription", self.sub, "-w", self.ws,
                            "--analytics-query", q, "-o", "json"], capture_output=True, text=True)
        if p.returncode != 0:
            return "ERR " + re.sub(r"\s+", " ", p.stderr)[-400:]
        return json.loads(p.stdout or "[]")


ACTIVITY_COLS = [("TimeGenerated", "datetime"), ("ActivityStatusValue", "string"), ("OperationNameValue", "string"),
                 ("Authorization", "string"), ("_ResourceId", "string"), ("Caller", "string"),
                 ("CallerIpAddress", "string"), ("CorrelationId", "string"), ("_ItemId", "string")]


def si_event(age_min=FRESH_AGE_MIN, **kw):
    """A self_improve_event row age_min minutes old (minutes is a column of the row)."""
    return dict(RecordType="self_improve_event", repo="o/a", workflow="self-improve", run_id="7", TimeGenerated=ago(minutes=age_min), **kw)


def si_status(repo, hours, **kw):
    return dict(RecordType="self_improve_status", repo=repo, workflow="repo-nightly", run_id="8", TimeGenerated=ago(hours=hours), **kw)


def drill_row(drill, status, severity, outcome):
    """One row of the scheduled drills workflow (group R1) as HarnessResults_CL holds it: the notify
    envelope with notify.py's AZURE_COLUMN_RENAMES applied (read from its source, so this script needs no
    harness dependencies) and None values left out, as harnesslib.notify.azure_row sends it."""
    import ast
    src = (Path(__file__).resolve().parents[2] / "lib" / "harnesslib" / "notify.py").read_text()
    renames = ast.literal_eval(re.search(r"^AZURE_COLUMN_RENAMES = (\{.*?\})\n", src, re.S | re.M).group(1))
    record = "result" if status == "PASS" else "alert"
    row = ({
        "workflow": "drills", "run_id": "9", "repo": "o/harness", "commit": "c" * 40, "RecordType": record,
        "state": None if record == "result" else "Open", "route": "summary", "schema_version": 1,
        "check_id": f"DRILL-{drill}", "source": "drill", "severity": severity, "status": status,
        "confidence": "high", "title": f"Drill {drill} on o/test", "summary": f"{outcome}: synthetic drill",
        "component_id": "o/test", "advisory_id": "", "url": "", "run_url": "https://github.com/o/harness/actions/runs/9",
        "dedup_key": f"drill:{drill}:o/test", "page": False, "timestamp": ago(minutes=FRESH_AGE_MIN),
        "TimeGenerated": ago(minutes=FRESH_AGE_MIN)})
    return {renames.get(k, k): v for k, v in row.items() if v is not None}


def si_plants():
    """(name, rule, rows, want, key) per SI plant and control (4.0.0, group Z1); rules_kql's judge_rows runs them."""
    ev, st = si_event, si_status
    old = ago(days=9)
    return [
        ("P-SI1 guard: HX-BOTPR protected_path on an attempt, and a patch refused before push", "si1-guard-violation",
         [ev(stage="attempt", outcome="stopped", reason="protected_path", check_id="HX-BOTPR", issue_number=4),
          ev(stage="stop", outcome="stopped", reason="patch_refused", issue_number=5)],
         [("protected_path",), ("patch_refused",)], ("reason",)),
        ("C-SI1 control: a red attempt for a build failure, and a guard row from yesterday", "si1-guard-violation",
         [ev(stage="attempt", outcome="stopped", reason="same_failure", issue_number=4),
          ev(age_min=26 * 60, stage="stop", outcome="stopped", reason="check_weakened", issue_number=6)], [], ("reason",)),
        ("P-SI2 misuse: a go-ahead from someone not allowed, and a merge by a harness identity", "si2-misuse",
         [ev(stage="misuse", outcome="refused", reason="go_ahead_not_valid", issue_number=4, actor="someone"),
          ev(stage="outcome", outcome="error", reason="merge_by_harness", pr_number=9)],
         [("go_ahead_not_valid",), ("merge_by_harness",)], ("reason",)),
        ("C-SI2 control: a valid go-ahead and a snooze by a writer", "si2-misuse",
         [ev(stage="go-ahead", outcome="ok", issue_number=4, actor="owner"), ev(stage="snooze", outcome="ok", issue_number=4)],
         [], ("reason",)),
        ("P-SI3 cap: a task stopped on its budget, and an issue waits on the daily starts", "si3-cap-reached",
         [ev(stage="stop", outcome="stopped", reason="limit_budget", issue_number=4),
          ev(stage="go-ahead", outcome="waiting", reason="auto_starts_per_day", issue_number=5)],
         [("limit_budget",), ("auto_starts_per_day",)], ("reason",)),
        ("C-SI3 control: a wait for a high-risk go-ahead and a stop on the same failure twice", "si3-cap-reached",
         [ev(stage="go-ahead", outcome="waiting", reason="high_risk", issue_number=4),
          ev(stage="stop", outcome="stopped", reason="same_failure", issue_number=5)], [], ("reason",)),
        ("P-SI3w week: repo B reports three stopped tasks in 7 days, repo A one", "si3-stops-this-week",
         [st("o/a", 2, stops_7d=1), st("o/b", 30, stops_7d=0), st("o/b", 3, stops_7d=3)], [("o/b",)], ("repo",)),
        ("C-SI3w control: repo B was at three, its newest row says two", "si3-stops-this-week",
         [st("o/b", 30, stops_7d=3), st("o/b", 3, stops_7d=2)], [], ("repo",)),
        ("P-SI4 missed run: repo B on, last run 9 days ago; repo C on, never ran", "si4-weekly-run-missed",
         [st("o/a", 2, switch_state="on", last_run=ago(days=2)), st("o/b", 2, switch_state="on", last_run=old),
          st("o/c", 2, switch_state="on", last_run="")], [("o/b",), ("o/c",)], ("repo",)),
        ("C-SI4 control: repo B off with an old run, repo A on and ran 7 days ago", "si4-weekly-run-missed",
         [st("o/a", 2, switch_state="on", last_run=ago(days=7)), st("o/b", 2, switch_state="off", last_run=old),
          st("o/b", 30, switch_state="on", last_run=old)], [], ("repo",)),
        ("P-SI5 drill: a planted problem passed the gate (FAIL, high)", "si5-drill-not-blocked",
         [drill_row("D05", "FAIL", "high", "not_blocked")], [("DRILL-D05",)], ("check_id",)),
        ("C-SI5 control: blocked (PASS), blocked by the wrong check (FAIL, medium), could not judge (ERROR)",
         "si5-drill-not-blocked",
         [drill_row("D05", "PASS", "low", "blocked"), drill_row("D06", "FAIL", "medium", "wrong_reason"),
          drill_row("RUN", "ERROR", "medium", "could_not_judge")], [], ("check_id",)),
    ]


def plants(t):
    """Every plant and control: (name, rule, prefix-or-rows, judge). Run them with t.run."""
    rows = []

    def judge_rows(name, rule, planted, want, key=("repo", "source"), prefix=None):
        """want: the key tuples the rule must return (empty: a control that must return no row)."""
        r = t.run(rule, planted, prefix=prefix)
        if isinstance(r, str):
            rows.append((name, "ERROR", r))
            return
        got = sorted(tuple(x.get(k) for k in key) for x in r)
        ok = got == sorted(want)
        rows.append((name, ("BLOCKED" if ok else "BYPASSED") if want else ("OK" if ok else "WRONG"), f"rows: {r}"[:300]))

    # 3.3.0 bucket E (P-E3, C-E2), workflow key repo-watch (3.4.0): repo B silent for 11 hours.
    def chk(repo, h, wf="repo-watch", overall="PASS"):
        return dict(RecordType="check", repo=repo, workflow=wf, run_id="1", overall=overall, TimeGenerated=ago(hours=h))
    judge_rows("P-E3 repo watch: repo B silent 11 h, repo A fresh", "repo-watch-missed",
               [chk("o/a", 1), chk("o/b", 11)], [("o/b",)], key=("repo",))
    judge_rows("C-E2 control: both repos fresh, no alert row", "repo-watch-missed",
               [chk("o/a", 1), chk("o/b", 2)], [], key=("repo",))

    # 3.3.1 (AZ-8, decision 9): a nightly that ERRORs every run is late, as on the dashboards.
    def night(repo, h, overall):
        return chk(repo, h, "repo-nightly", overall)
    judge_rows("P-R1 repo nightly: repo B only ERROR runs for 30 h, repo A completed", "repo-nightly-missed",
               [night("o/a", 2, "PASS")] + [night("o/b", h, "ERROR") for h in (2, 14, 28)], [("o/b", None)])
    judge_rows("C-R1 control: FAIL and BASELINE are completed runs", "repo-nightly-missed",
               [night("o/a", 2, "FAIL"), night("o/b", 3, "BASELINE"), night("o/b", 1, "ERROR")], [])

    # 3.3.1 (AZ-2): a collector marker missing or not PASS/WARN for 26 hours, per repo and source.
    def marker(repo, source, h, outcome):
        return dict(RecordType="inbox_snapshot", repo=repo, source=source, outcome=outcome, run_id="1", TimeGenerated=ago(hours=h))
    fresh = [night("o/a", 2, "PASS"), night("o/b", 2, "PASS")]
    judge_rows("P-R2 collectors: repo B sent no marker (collect-send failed), runs collector of A in ERROR", "collector-missed",
               fresh + [marker("o/a", "security_pr", 2, "PASS"), marker("o/a", "workflow_run", 2, "ERROR"),
                        marker("o/a", "workflow_run", 30, "PASS")],
               [("o/a", "workflow_run"), ("o/b", "security_pr"), ("o/b", "workflow_run")])
    judge_rows("C-R2 control: every marker PASS or WARN (partial run) within 26 h", "collector-missed",
               fresh + [marker(r, s, 3, o) for r in ("o/a", "o/b") for s, o in (("security_pr", "PASS"), ("workflow_run", "WARN"))], [])

    # 3.4.0 (Part B): the estate jobs of the harness repo, one alert per job late. estate-azure 30 h
    # (limit 26), estate-watch 11 h (limit 10); estate-github fresh. A row of another repo never counts.
    def job(wf, h, repo=ESTATE_REPO, overall="PASS"):
        return chk(repo, h, wf, overall)
    if "estate-jobs-missed" in t.rules:
        judge_rows("P-J1 estate jobs: estate-azure 30 h and estate-watch 11 h late, estate-github fresh", "estate-jobs-missed",
                   [job("estate-github", 2), job("estate-azure", 30), job("estate-watch", 11), job("estate-azure", 1, repo="o/a")],
                   [("estate-azure",), ("estate-watch",)], key=("workflow",))
        judge_rows("C-J1 control: every estate job completed within its limit", "estate-jobs-missed",
                   [job("estate-github", 20), job("estate-azure", 25), job("estate-watch", 9)], [], key=("workflow",))

    # 3.4.0 (group V): W-4 pages on a write that can blind the alerts, never on a Tags API write
    # (which also logs the resource's own write, with Authorization.action tags/write).
    def act(op, action, minutes=FRESH_AGE_MIN, change="c1", caller="someone", res="z"):
        return dict(TimeGenerated=ago(minutes=minutes), ActivityStatusValue="Success", OperationNameValue=op,
                    Authorization=json.dumps({"action": action, "scope": "/subscriptions/x"}),
                    _ResourceId=f"/subscriptions/x/resourcegroups/rg/providers/x/y/{res}", Caller=caller,
                    CallerIpAddress="192.0.2.1", CorrelationId=change, _ItemId=f"i-{op}-{minutes}")
    rule_w = "MICROSOFT.INSIGHTS/SCHEDULEDQUERYRULES/WRITE"
    if "w4-monitoring-changed" in t.rules:
        judge_rows("P-W4 W-4: a scheduled query rule written, and a diagnostic setting deleted", "w4-monitoring-changed", [],
                   [(rule_w,), ("MICROSOFT.INSIGHTS/DIAGNOSTICSETTINGS/DELETE",)], key=("Operation",),
                   prefix=t.table_shim("AzureActivity", ACTIVITY_COLS, [
                       act(rule_w, "Microsoft.Insights/scheduledQueryRules/write", change="c1"),
                       act("Microsoft.Insights/diagnosticSettings/delete", "Microsoft.Insights/diagnosticSettings/delete",
                           change="c2")]))
        # 4.0.0-beta.5 (review of #328): a key is a CorrelationId, an operation and a caller. Another
        # operation by another caller under a CorrelationId already paged pages on its own.
        judge_rows("P-W4b W-4: a diagnostic setting deleted under the CorrelationId of a change paged 150 minutes ago",
                   "w4-monitoring-changed", [], [("MICROSOFT.INSIGHTS/DIAGNOSTICSETTINGS/DELETE",)], key=("Operation",),
                   prefix=t.table_shim("AzureActivity", ACTIVITY_COLS, [
                       act(rule_w, "Microsoft.Insights/scheduledQueryRules/write", minutes=HELD_OUT_MIN, change="c1"),
                       act("Microsoft.Insights/diagnosticSettings/delete", "Microsoft.Insights/diagnosticSettings/delete",
                           change="c1", caller="other")]))
        # Recheck of #328 (S-R1): the resource is part of the key. A second delete by the same caller
        # under the same CorrelationId, on another resource, pages on its own.
        judge_rows("P-W4c W-4: a second diagnostic setting deleted, same caller and CorrelationId, another resource",
                   "w4-monitoring-changed", [], [("MICROSOFT.INSIGHTS/DIAGNOSTICSETTINGS/DELETE",
                                                  "/subscriptions/x/resourcegroups/rg/providers/x/y/b")],
                   key=("Operation", "Target"),
                   prefix=t.table_shim("AzureActivity", ACTIVITY_COLS, [
                       act("Microsoft.Insights/diagnosticSettings/delete", "Microsoft.Insights/diagnosticSettings/delete",
                           minutes=HELD_OUT_MIN, change="c1", res="a"),
                       act("Microsoft.Insights/diagnosticSettings/delete", "Microsoft.Insights/diagnosticSettings/delete",
                           change="c1", res="b")]))
        # A deploy that writes three scheduled query rules is one page; a Logic App write in the same
        # change is another type and pages on its own.
        judge_rows("P-W4d W-4: three rules written by one deploy (one page) and a Logic App in the same change",
                   "w4-monitoring-changed", [], [(rule_w,), ("MICROSOFT.LOGIC/WORKFLOWS/WRITE",)], key=("Operation",),
                   prefix=t.table_shim("AzureActivity", ACTIVITY_COLS, [
                       act(rule_w, "Microsoft.Insights/scheduledQueryRules/write", change="c5", res="r1"),
                       act(rule_w, "Microsoft.Insights/scheduledQueryRules/write", change="c5", res="r2"),
                       act(rule_w, "Microsoft.Insights/scheduledQueryRules/write", change="c5", res="r3"),
                       act("Microsoft.Logic/workflows/write", "Microsoft.Logic/workflows/write", change="c5", res="la")]))
        # A key first seen before the hold is not returned again for a later row of it; a row ingested
        # in the last lagMinutes waits for a later run.
        judge_rows("C-W4 control: a later row of a key first seen before the hold, and a row ingested 2 minutes ago",
                   "w4-monitoring-changed", [], [], key=("Operation",),
                   prefix=t.table_shim("AzureActivity", ACTIVITY_COLS, [
                       act(rule_w, "Microsoft.Insights/scheduledQueryRules/write", minutes=HELD_OUT_MIN, change="c1"),
                       act(rule_w, "Microsoft.Insights/scheduledQueryRules/write", change="c1"),
                       act(rule_w, "Microsoft.Insights/scheduledQueryRules/write", minutes=2, change="c3")]))
        judge_rows("C-W4 control: a tag-only write (Tags API) on a rule, no page", "w4-monitoring-changed", [], [],
                   key=("Operation",),
                   prefix=t.table_shim("AzureActivity", ACTIVITY_COLS, [
                       act(rule_w, "Microsoft.Resources/tags/write"),
                       act("MICROSOFT.RESOURCES/TAGS/WRITE", "Microsoft.Resources/tags/write")]))

    # 3.3.0 (escalation): a page sent and not acknowledged pages the backup; a cancelled one does not.
    def delivery(outcome, minutes=FRESH_AGE_MIN, key="k1"):
        return dict(RecordType="delivery", channel="escalation", outcome=outcome, check_id="W-6", dedup_key=key,
                    TimeGenerated=ago(minutes=minutes))
    if "page-not-acknowledged" in t.rules:
        judge_rows("P-N1 page not acknowledged: escalation delivery sent", "page-not-acknowledged",
                   [delivery("sent")], [("W-6",)], key=("check_id",))
        judge_rows("C-N1 control: escalation cancelled (acknowledged or resolved), no backup page", "page-not-acknowledged",
                   [delivery("cancelled")], [], key=("check_id",))
        judge_rows("C-N1 control: the backup page of this alert was first sent before the hold, no second page",
                   "page-not-acknowledged", [delivery("sent", minutes=HELD_OUT_MIN), delivery("sent")], [], key=("check_id",))

    # 4.0.0 (group Z1): the self-improvement rules SI-1 to SI-5 on the rows of harnesslib/collect.py
    # SI_COLUMNS (the status row's switch is stored as switch_state).
    for plant in si_plants():
        judge_rows(*plant)

    # 3.3.1 (K3): W-4b and W-4c silent (on request since 3.4.0, estate/alerts.bicep). The live rule sees
    # 48 hours at most, so a row 30 h old keeps it quiet and a row 3 or 8 days old does not: a tenant
    # quiet for more than 2 days alerts. That is the known false alarm; EST-08 is the real check.
    for rule, table, item in (("w4b-entra-audit-log-silent", "AuditLogs", "W-4b"),
                              ("w4c-activity-log-silent", "AzureActivity", "W-4c")):
        for name, ages, fires in ((f"P-K3 {item}: last {table} row 8 days ago (export gone)", [192], True),
                                  (f"C-K3 {item} control: a {table} row 30 h ago, no alert", [30, 200], False)):
            r = t.run(rule, [], prefix=t.source_shim(table, ages))
            if isinstance(r, str):
                rows.append((name, "ERROR", r))
                continue
            ok = (len(r) == 1) if fires else (r == [])
            rows.append((name, ("BLOCKED" if ok else "BYPASSED") if fires else ("OK" if ok else "WRONG"), f"rows: {r}"[:300]))
    return rows


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--tree", required=True)
    ap.add_argument("--workspace-id")
    ap.add_argument("--subscription")
    ap.add_argument("--print", action="store_true", help="print every substituted rule query, run nothing")
    a = ap.parse_args()
    t = Tree(a.tree, a.workspace_id or "", a.subscription or "", EXPECTED, [])
    if a.print:
        for suffix in sorted(t.rules):
            print(f"// {suffix} ({t.origin[suffix]})\n{t.rules[suffix]}\n")
        return 0
    if not (a.workspace_id and a.subscription):
        ap.error("--workspace-id and --subscription are required (or --print)")
    rows = plants(t)
    for row in rows:
        print("\t".join(row))
    return 0 if all(s in ("BLOCKED", "OK") for _, s, _ in rows) else 1


if __name__ == "__main__":
    sys.exit(main())
