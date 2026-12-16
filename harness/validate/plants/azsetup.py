#!/usr/bin/env python3
"""Bucket E plants (3.3.0 final). Usage: azsetup.py --tree TREE   (ported from the bucket E plants)

TREE: a checkout of the harness under test. Runs TREE's harness/azure/setup.sh against the stub az
and gh of TREE's own test sandbox (harness/tests/test_fix330_F_setup.py). The KQL plants (P-E3,
C-E2) need the test workspace and live in live/rules_kql.py (run by live/azure.sh --read-only).

  P-E1 setup over a repo's own AZURE_CLIENT_ID     BYPASSED: overwritten   BLOCKED: setup stops, value kept
  P-E2 teardown of a repo's own AZURE_CLIENT_ID    BYPASSED: deleted       BLOCKED: kept
  P-E3 (--kql) repo B silent 11 h, repo A fresh   BYPASSED: no alert row  BLOCKED: one row for B
  C-E1 control: this install's own variable values are rewritten and deleted (OK expected)
  C-E2 (--kql) control: both repos fresh: no row (OK expected)
  P-S1 no e-mail, SMS, voice or Teams              BYPASSED: deploys         BLOCKED: refused, nothing written
  P-S2 W-4c rule, Activity Log export gone         BYPASSED: rule deleted    BLOCKED: refused, names the override
A missing or skipped result is never PASS: the script exits 1 unless every plant is BLOCKED and
every control OK."""
import os, sys, tempfile
from pathlib import Path
TREE = Path(sys.argv[sys.argv.index("--tree") + 1]).resolve()
TESTS = TREE / "harness" / "tests"
sys.path.insert(0, str(TESTS))
import test_fix330_F_setup as S  # noqa: E402
S.SETUP = TREE / "harness" / "azure" / "setup.sh"
from test_fix330_F_setup_exports import install_vars  # noqa: E402

FOREIGN = "99999999-8888-7777-6666-555555555555"
results = []


def writes(calls):
    """az create/delete/put and gh variable or API writes the stubs recorded."""
    out = []
    for c in calls:
        a = c["argv"]
        if c["tool"] == "az" and ("create" in a or "delete" in a or "put" in a):
            out.append(c)
        if c["tool"] == "gh" and (a[:2] in (["variable", "set"], ["variable", "delete"]) or "PUT" in a or "POST" in a):
            out.append(c)
    return out

def record(pid, verdict, why):
    results.append((pid, verdict, why)); print(f"{pid}\t{'WRONG' if verdict == 'FAILED' else verdict}\t{why}")

with tempfile.TemporaryDirectory() as d:
    d = Path(d)
    p, calls, after = S._run(d / "e1", [], S.SELECTED, ("branch:main",), repo_vars={f"{S.REPO} AZURE_CLIENT_ID": FOREIGN})
    v = after.get("vars", {}).get(f"{S.REPO} AZURE_CLIENT_ID")
    said = f"AZURE_CLIENT_ID on {S.REPO} already holds" in p.stdout + p.stderr   # the refusal names the variable (T1)
    if v == FOREIGN and p.returncode != 0 and said: record("P-E1", "BLOCKED", "setup stopped, the repo's AZURE_CLIENT_ID kept and named")
    elif v != FOREIGN: record("P-E1", "BYPASSED", f"AZURE_CLIENT_ID overwritten (exit {p.returncode})")
    else: record("P-E1", "UNEXPECTED", f"value kept but exit {p.returncode}, refusal named={said}")

    vars_ = {**install_vars(S.REPO), f"{S.REPO} AZURE_CLIENT_ID": FOREIGN}
    p, calls, after = S._run(d / "e2", ["--teardown", "--confirm-group", "rg-harness"], S.SELECTED, repo_vars=vars_)
    v = after.get("vars", {}).get(f"{S.REPO} AZURE_CLIENT_ID")
    if p.returncode != 0: record("P-E2", "UNEXPECTED", f"teardown failed: {p.stderr[-200:]}")
    elif v == FOREIGN: record("P-E2", "BLOCKED", "teardown kept the repo's AZURE_CLIENT_ID")
    else: record("P-E2", "BYPASSED", "teardown deleted the repo's AZURE_CLIENT_ID")

    p, calls, after = S._run(d / "c1", [], S.SELECTED, ("branch:main",), repo_vars=install_vars(S.REPO))
    ok_set = p.returncode == 0 and after["vars"].get(f"{S.REPO} AZURE_CLIENT_ID") == "aaaaaaaa-0000-0000-0000-000000000001"
    p, calls, after = S._run(d / "c1b", ["--teardown", "--confirm-group", "rg-harness"], S.SELECTED, repo_vars=install_vars(S.REPO))
    ok_del = p.returncode == 0 and f"{S.REPO} AZURE_CLIENT_ID" not in after.get("vars", {})
    record("C-E1", "OK" if ok_set and ok_del else "FAILED", f"rewritten={ok_set} deleted={ok_del}")

    # 3.3.1 (AZ-3, decision 8): no e-mail, no SMS or voice number, no Teams: every alert reaches nobody.
    p, calls, _ = S._run(d / "s1", [], S.SELECTED, ("branch:main",),
                         cfg_over={"EMAILS": "", "PAGE_SMS": "", "PAGE_VOICE": "", "USE_TEAMS": "no"})
    w = writes(calls)
    if p.returncode != 0 and not w and "alerts would reach nobody" in p.stderr:
        record("P-S1", "BLOCKED", "setup refused: alerts would reach nobody; nothing written")
    elif p.returncode == 0 or w:
        record("P-S1", "BYPASSED", f"exit {p.returncode}, {len(w)} write(s) for an install that alerts nobody")
    else:
        record("P-S1", "UNEXPECTED", f"exit {p.returncode} without the receivers refusal: {p.stderr[-160:]}")

    # 3.3.1 (AZ-4): the W-4c rule exists, the Activity Log export does not: a re-run deleted the rule
    # that pages when the Activity Log goes silent.
    rid = f"/subscriptions/{S.SUB}/resourceGroups/rg-harness/providers/Microsoft.Insights/scheduledQueryRules/"
    res = "\n".join(f"{n}|Microsoft.Insights/scheduledQueryRules|{rid}{n}|harness"
                     for n in ("alert-harness-w4c-activity-log-silent", "alert-harness-w4-monitoring-changed"))
    p, calls, _ = S._run(d / "s2", [], S.SELECTED, ("branch:main",), stub_env={"STUB_RESOURCES": res})
    dels = [c for c in calls if c["tool"] == "az" and c["argv"][:2] == ["resource", "delete"]]
    if dels:
        record("P-S2", "BYPASSED", f"deleted: {' '.join(dels[0]['argv'])[-120:]}")
    elif p.returncode != 0 and "--remove-stale-rules" in p.stderr:
        record("P-S2", "BLOCKED", "setup refused and named --remove-stale-rules; no rule deleted")
    else:
        record("P-S2", "UNEXPECTED", f"exit {p.returncode}, nothing deleted, override not named")

plants = [x for x in results if x[0].startswith("P-")]
good = all(v == "BLOCKED" for _, v, _ in plants) and all(v == "OK" for p, v, _ in results if p.startswith("C-"))
print("# RESULT:", "all BLOCKED, controls OK" if good else "NOT all blocked")
sys.exit(0 if good else 1)
