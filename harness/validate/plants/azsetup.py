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

def record(pid, verdict, why):
    results.append((pid, verdict, why)); print(f"{pid}\t{'WRONG' if verdict == 'FAILED' else verdict}\t{why}")

with tempfile.TemporaryDirectory() as d:
    d = Path(d)
    p, calls, after = S._run(d / "e1", [], S.SELECTED, ("branch:main",), repo_vars={f"{S.REPO} AZURE_CLIENT_ID": FOREIGN})
    v = after.get("vars", {}).get(f"{S.REPO} AZURE_CLIENT_ID")
    if v == FOREIGN and p.returncode != 0: record("P-E1", "BLOCKED", "setup stopped, the repo's AZURE_CLIENT_ID kept")
    elif v != FOREIGN: record("P-E1", "BYPASSED", f"AZURE_CLIENT_ID overwritten (exit {p.returncode})")
    else: record("P-E1", "UNEXPECTED", f"value kept but exit {p.returncode}")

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

plants = [x for x in results if x[0].startswith("P-")]
good = all(v == "BLOCKED" for _, v, _ in plants) and all(v == "OK" for p, v, _ in results if p.startswith("C-"))
print("# RESULT:", "all BLOCKED, controls OK" if good else "NOT all blocked")
sys.exit(0 if good else 1)
