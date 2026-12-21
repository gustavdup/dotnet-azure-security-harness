#!/usr/bin/env python3
"""Planted rows through the alert rules of a tree's core/results.bicep, run read-only on a Log
Analytics workspace (ported from the bucket E plants and their KQL fixtures). The table is shadowed
by a datatable of planted rows, so nothing is written and the workspace's own rows are not read.
ingestion_time() becomes TimeGenerated (a datatable has no ingestion time).

  rules_kql.py --tree <harness checkout> --workspace-id <customerId> --subscription <id>

Prints `name<TAB>status<TAB>why`: BLOCKED (the rule fires), BYPASSED (it stays silent), OK or WRONG
for controls, ERROR when the query did not run. Exit 1 unless every plant is BLOCKED and every
control OK.
"""
import argparse
import json
import re
import subprocess
import sys
from datetime import datetime, timedelta, timezone

NOW = datetime.now(timezone.utc)
KT = {"datetime": "datetime", "string": "string", "int": "int", "boolean": "bool"}


def ago(**kw):
    return (NOW - timedelta(**kw)).strftime("%Y-%m-%dT%H:%M:%SZ")


# A log search alert scans at most 2 days, even when its query says ago(7d) (Azure Monitor, "Create
# log search alert rules", Override query time range). A datatable is not clipped, so the source
# shims below drop older rows themselves: a plant must not pass here and fire live (3.3.1, K3).
ALERT_SCAN_HOURS = 48


class Tree:
    def __init__(self, root, ws, sub, expected=(), daily=()):
        self.src = open(f"{root}/harness/azure/core/results.bicep").read()
        self.alerts = open(f"{root}/harness/azure/estate/alerts.bicep").read()
        self.cols = re.findall(r"\{ name: '(\w+)', type: '(\w+)' \}", self.src.split("var columns = [")[1].split("\n]")[0])
        self.ws, self.sub = ws, sub
        self.expected, self.daily = list(expected), list(daily)
        self.rules = self._rules()
        self.rules.update(self._silent_rules())

    def _sub(self, q):
        table, freq, overlap = "HarnessResults_CL", 15, 5
        m = re.search(r"var missedBase = '(.*)'\n", self.src)
        if m:
            mb = m.group(1)
            q = re.sub(r"\$\{replace\(missedBase, '\{WF\}', '([\w-]+)'\)\}", lambda x: mb.replace("{WF}", x.group(1)), q)
        ob = re.search(r"var overdueBase = '(.*)'\n", self.src).group(1)
        cm = re.search(r"var completed = '(.*)'\n", self.src)
        if cm:
            q = q.replace("${completed}", cm.group(1))
        q = q.replace("${overdueBase}", ob).replace("${tableName}", table).replace("${fresh}", f"ingestion_time() > ago({freq + overlap}m)")
        q = q.replace("${60 + overlapMinutes}", str(60 + overlap))
        q = q.replace("${expectedList}", json.dumps(self.expected)).replace("${dailyList}", json.dumps(self.daily))
        assert "${" not in q, q
        return q.replace("ingestion_time()", "TimeGenerated")

    def _rules(self):
        out = {}
        for m in re.finditer(r"suffix: '([^']+)'.*?query: '(.*?)'\n", self.src, re.S):
            out[m.group(1)] = self._sub(m.group(2))
        return out

    def _silent_rules(self):
        """W-4b and W-4c from estate/alerts.bicep, the hours at their parameter defaults."""
        block = self.alerts.split("var silentRules = [")[1].split("\n]")[0]
        out = {}
        for m in re.finditer(r"suffix: '([^']+)'.*?query: '(.*?)'\n", block, re.S):
            q = re.sub(r"\$\{(\w+)\}", lambda x: re.search(rf"param {x.group(1)} int = (\d+)", self.alerts).group(1), m.group(2))
            assert "${" not in q, q
            out[m.group(1)] = q
        return out

    @staticmethod
    def source_shim(table, hours_ago):
        """`let <table>` with one row per age in hours; rows the live rule cannot see are dropped."""
        seen = [h for h in hours_ago if h <= ALERT_SCAN_HOURS]
        return f"let {table} = datatable(TimeGenerated:datetime)[{', '.join(f'datetime({ago(hours=h)})' for h in seen)}];\n"

    def shim(self, rows):
        head = ", ".join(f"{n}:{KT[t]}" for n, t in self.cols)

        def lit(v, t):
            if v is None:
                return {"datetime": "datetime(null)", "string": '""', "int": "int(null)", "boolean": "bool(null)"}[t]
            return {"datetime": f"datetime({v})", "string": json.dumps(str(v)), "int": f"int({v})", "boolean": "true" if v else "false"}[t]
        body = ", ".join(", ".join(lit(r.get(n), t) for n, t in self.cols) for r in rows)
        return f"let HarnessResults_CL = datatable({head})[{body}];\n"

    def run(self, rule, rows, prefix=None):
        q = (self.shim(rows) if prefix is None else prefix) + self.rules[rule]
        p = subprocess.run(["az", "monitor", "log-analytics", "query", "--subscription", self.sub, "-w", self.ws,
                            "--analytics-query", q, "-o", "json"], capture_output=True, text=True)
        if p.returncode != 0:
            return "ERR " + re.sub(r"\s+", " ", p.stderr)[-400:]
        return json.loads(p.stdout or "[]")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--tree", required=True)
    ap.add_argument("--workspace-id", required=True)
    ap.add_argument("--subscription", required=True)
    a = ap.parse_args()
    t = Tree(a.tree, a.workspace_id, a.subscription, ["o/a", "o/b"], [])
    rows = []

    def chk(repo, h):
        return dict(RecordType="check", repo=repo, workflow="advisory-watch", run_id="1", overall="PASS", TimeGenerated=ago(hours=h))
    r = t.run("advisory-watch-missed", [chk("o/a", 1), chk("o/b", 11)])
    if isinstance(r, str):
        rows.append(("P-E3 advisory watch: repo B silent 11 h, repo A fresh", "ERROR", r))
    else:
        rows.append(("P-E3 advisory watch: repo B silent 11 h, repo A fresh",
                     "BLOCKED" if [x.get("repo") for x in r] == ["o/b"] else "BYPASSED", f"rows: {r}"[:300]))
    r = t.run("advisory-watch-missed", [chk("o/a", 1), chk("o/b", 2)])
    rows.append(("C-E2 control: both repos fresh, no alert row", "ERROR" if isinstance(r, str) else ("OK" if r == [] else "WRONG"),
                 f"rows: {r}"[:300]))

    def judge(name, rule, planted, want):
        """want: the (repo, source) pairs (source None for a missed-run rule) the rule must return."""
        r = t.run(rule, planted)
        if isinstance(r, str):
            rows.append((name, "ERROR", r))
            return
        got = sorted((x.get("repo"), x.get("source")) for x in r)
        ok = got == sorted(want)
        rows.append((name, ("BLOCKED" if ok else "BYPASSED") if want else ("OK" if ok else "WRONG"), f"rows: {r}"[:300]))

    # 3.3.1 (AZ-8, decision 9): a nightly that ERRORs every run is late, as on the dashboards.
    def night(repo, h, overall):
        return dict(RecordType="check", repo=repo, workflow="nightly-estate", run_id="1", overall=overall, TimeGenerated=ago(hours=h))
    judge("P-R1 nightly: repo B only ERROR runs for 30 h, repo A completed", "nightly-check-missed",
          [night("o/a", 2, "PASS")] + [night("o/b", h, "ERROR") for h in (2, 14, 28)], [("o/b", None)])
    judge("C-R1 control: FAIL and BASELINE are completed runs", "nightly-check-missed",
          [night("o/a", 2, "FAIL"), night("o/b", 3, "BASELINE"), night("o/b", 1, "ERROR")], [])

    # 3.3.1 (AZ-2): a collector marker missing or not PASS/WARN for 26 hours, per repo and source.
    def marker(repo, source, h, outcome):
        return dict(RecordType="inbox_snapshot", repo=repo, source=source, outcome=outcome, run_id="1", TimeGenerated=ago(hours=h))
    fresh = [night("o/a", 2, "PASS"), night("o/b", 2, "PASS")]
    judge("P-R2 collectors: repo B sent no marker (collect-send failed), runs collector of A in ERROR", "collector-missed",
          fresh + [marker("o/a", "security_pr", 2, "PASS"), marker("o/a", "workflow_run", 2, "ERROR"),
                   marker("o/a", "workflow_run", 30, "PASS")],
          [("o/a", "workflow_run"), ("o/b", "security_pr"), ("o/b", "workflow_run")])
    judge("C-R2 control: every marker PASS or WARN (partial run) within 26 h", "collector-missed",
          fresh + [marker(r, s, 3, o) for r in ("o/a", "o/b") for s, o in (("security_pr", "PASS"), ("workflow_run", "WARN"))], [])

    # 3.3.1 (K3): W-4b and W-4c. The live rule sees 48 hours at most, so a row 30 h old keeps it
    # quiet and a row 3 or 8 days old does not: a tenant quiet for more than 2 days alerts. That is
    # the known false alarm; telling quiet from a broken export needs a heartbeat (README).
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

    for row in rows:
        print("\t".join(row))
    return 0 if all(s in ("BLOCKED", "OK") for _, s, _ in rows) else 1


if __name__ == "__main__":
    sys.exit(main())
