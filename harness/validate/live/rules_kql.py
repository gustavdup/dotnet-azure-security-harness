#!/usr/bin/env python3
"""Planted rows through the alert rules of a tree's results/main.bicep, run read-only on a Log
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


class Tree:
    def __init__(self, root, ws, sub, expected=(), daily=()):
        self.src = open(f"{root}/harness/azure/results/main.bicep").read()
        self.cols = re.findall(r"\{ name: '(\w+)', type: '(\w+)' \}", self.src.split("var columns = [")[1].split("\n]")[0])
        self.ws, self.sub = ws, sub
        self.expected, self.daily = list(expected), list(daily)
        self.rules = self._rules()

    def _sub(self, q):
        table, freq, overlap = "HarnessResults_CL", 15, 5
        m = re.search(r"var missedBase = '(.*)'\n", self.src)
        if m:
            mb = m.group(1)
            q = re.sub(r"\$\{replace\(missedBase, '\{WF\}', '([\w-]+)'\)\}", lambda x: mb.replace("{WF}", x.group(1)), q)
        ob = re.search(r"var overdueBase = '(.*)'\n", self.src).group(1)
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

    def shim(self, rows):
        head = ", ".join(f"{n}:{KT[t]}" for n, t in self.cols)

        def lit(v, t):
            if v is None:
                return {"datetime": "datetime(null)", "string": '""', "int": "int(null)", "boolean": "bool(null)"}[t]
            return {"datetime": f"datetime({v})", "string": json.dumps(str(v)), "int": f"int({v})", "boolean": "true" if v else "false"}[t]
        body = ", ".join(", ".join(lit(r.get(n), t) for n, t in self.cols) for r in rows)
        return f"let HarnessResults_CL = datatable({head})[{body}];\n"

    def run(self, rule, rows):
        q = self.shim(rows) + self.rules[rule]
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
    for row in rows:
        print("\t".join(row))
    return 0 if all(s in ("BLOCKED", "OK") for _, s, _ in rows) else 1


if __name__ == "__main__":
    sys.exit(main())
