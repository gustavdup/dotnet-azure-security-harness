#!/usr/bin/env python3
"""Azure setup plants (bucket E 3.3.0, 3.3.1; 3.4.0 steps and parts). Usage: azsetup.py --tree TREE

TREE: a checkout of the harness under test. Runs TREE's harness/azure/setup.sh, one 3.4.0 command at a
time, against the stub az and gh of TREE's own test sandboxes (harness/tests/test_fix330_F_setup.py,
test_340_core_notify.py for core and notify, test_340_steps.py for the github part and upgrade). The KQL
plants (P-E3, C-E2 and the others) need the test workspace and live in live/rules_kql.py (run by
live/azure.sh --read-only).

  P-E1 core over a repo's own AZURE_CLIENT_ID       BYPASSED: touched         BLOCKED: never read or written,
                                                                                HARNESS_AZURE_CLIENT_ID set (4.0.0)
  P-E2 teardown harness, a repo's own AZURE_CLIENT_ID  BYPASSED: deleted       BLOCKED: kept, and a
       (with this install's value) and another install's HARNESS_AZURE_CLIENT_ID      HARNESS_AZURE_CLIENT_ID
                                                                                not this install's is kept
  C-E1 control: this install's own variable values are rewritten (core) and deleted (teardown harness)
  P-S1 notify with no e-mail, SMS, voice or Teams   BYPASSED: deploys         BLOCKED: refused, nothing written
  P-S2 W-4 rule, Activity Log not in the workspace   BYPASSED: rule deleted    BLOCKED: refused, names the override
  P-U1 upgrade, estate rules installed               BYPASSED: an estate write BLOCKED: only the github part (and core,
                                                                                notify when their revision rose)
  P-T1 teardown github, estate rule installed        BYPASSED: estate deleted  BLOCKED: estate rule kept
       (STUB_RESOURCES rows: name|type|id|harness-install|harness-part, as steps/teardown.sh reads them)
A step or command the tree does not build yet reports NOT_BUILT. A missing, skipped or NOT_BUILT result
is never PASS: the script exits 1 unless every plant is BLOCKED and every control OK."""
import re
import sys
import tempfile
from pathlib import Path

TREE = Path(sys.argv[sys.argv.index("--tree") + 1]).resolve()
TESTS = TREE / "harness" / "tests"
sys.path.insert(0, str(TESTS))
import test_fix330_F_setup as S  # noqa: E402
S.SETUP = TREE / "harness" / "azure" / "setup.sh"
from test_fix330_F_setup_exports import install_vars  # noqa: E402

FOREIGN = "99999999-8888-7777-6666-555555555555"
RID = f"/subscriptions/{S.SUB}/resourceGroups/rg-harness/providers/Microsoft.Insights/scheduledQueryRules/"
ESTATE_RULE = "alert-harness-n5-role-assigned"
results = []


def writes(calls):
    """az create/delete/put/update and gh variable or API writes the stubs recorded."""
    out = []
    for c in calls:
        a = c["argv"]
        if c["tool"] == "az" and any(v in a[:4] for v in ("create", "delete", "put", "update", "set", "tag")):
            out.append(c)
        if c["tool"] == "gh" and (a[:2] in (["variable", "set"], ["variable", "delete"]) or "PUT" in a or "POST" in a):
            out.append(c)
    return out


def record(pid, verdict, why):
    results.append((pid, verdict, why))
    print(f"{pid}\t{'WRONG' if verdict == 'FAILED' else verdict}\t{why}")


def not_built(p):
    """The tree does not know the command (an older tree: setup.sh says "unknown command"). 3.4.0
    round 2 N26: setup.sh no longer prints "not built yet"; every command of this release is built."""
    return "unknown command:" in p.stderr


def sandbox(name):
    """A test module of TREE, or None when the tree has none (the step is not built there)."""
    try:
        return __import__(name)
    except ImportError:
        return None


CN = sandbox("test_340_core_notify")   # G1: run() with the core and notify stub
ST = sandbox("test_340_steps")         # G2: Sandbox with the github part and upgrade stub


def core(d, **kw):
    if CN is None:
        return None
    p, calls, after, _ = CN.run(d, ["core"], **kw)
    return p, calls, after


def teardown(d, target, repo_vars):
    p, calls, after = S._run(d, ["teardown", target, "--confirm-group", "rg-harness"], S.SELECTED, repo_vars=repo_vars)
    return p, calls, after


with tempfile.TemporaryDirectory() as d:
    d = Path(d)
    # P-E1 (3.3.0 bucket E; 4.0.0): the core step never touches a repo's own AZURE_CLIENT_ID: the
    # harness's variable is HARNESS_AZURE_CLIENT_ID.
    r = core(d / "e1", repo_vars={f"{S.REPO} AZURE_CLIENT_ID": FOREIGN})
    if r is None or not_built(r[0]):
        record("P-E1", "NOT_BUILT", "step core is not built in this tree")
    else:
        p, calls, after = r
        v = after.get("vars", {}).get(f"{S.REPO} AZURE_CLIENT_ID")
        ours = after.get("vars", {}).get(f"{S.REPO} HARNESS_AZURE_CLIENT_ID")
        touched = [c for c in calls if c["tool"] == "gh" and c["argv"][:1] == ["variable"] and c["argv"][2:3] == ["AZURE_CLIENT_ID"]]
        if v == FOREIGN and p.returncode == 0 and not touched and ours == "aaaaaaaa-0000-0000-0000-000000000001":
            record("P-E1", "BLOCKED", "core left the repo's AZURE_CLIENT_ID alone and set HARNESS_AZURE_CLIENT_ID")
        elif v != FOREIGN or touched:
            record("P-E1", "BYPASSED", f"AZURE_CLIENT_ID touched ({len(touched)} gh variable calls, exit {p.returncode})")
        else:
            record("P-E1", "UNEXPECTED", f"value kept but exit {p.returncode}, HARNESS_AZURE_CLIENT_ID={ours!r}")

    # P-E2: teardown harness deletes a variable only when it still holds this install's value.
    # 4.0.0: a repo's own AZURE_CLIENT_ID is never the harness's, even with this install's value.
    own = "aaaaaaaa-0000-0000-0000-000000000001"
    vars_ = {**install_vars(S.REPO), f"{S.REPO} HARNESS_AZURE_CLIENT_ID": FOREIGN, f"{S.REPO} AZURE_CLIENT_ID": own}
    p, calls, after = teardown(d / "e2", "harness", vars_)
    v = after.get("vars", {}).get(f"{S.REPO} AZURE_CLIENT_ID")
    hv = after.get("vars", {}).get(f"{S.REPO} HARNESS_AZURE_CLIENT_ID")
    if not_built(p):
        record("P-E2", "NOT_BUILT", "command teardown is not built in this tree")
    elif p.returncode != 0:
        record("P-E2", "UNEXPECTED", f"teardown harness failed: {p.stderr[-200:]}")
    elif v == own and hv == FOREIGN:
        record("P-E2", "BLOCKED", "teardown harness kept the repo's AZURE_CLIENT_ID and another install's HARNESS_AZURE_CLIENT_ID")
    else:
        record("P-E2", "BYPASSED", f"teardown harness deleted AZURE_CLIENT_ID={v is None} HARNESS_AZURE_CLIENT_ID={hv is None}")

    # C-E1: this install's own values are rewritten by core and deleted by teardown harness.
    r = core(d / "c1", repo_vars=install_vars(S.REPO))
    p2, _, after2 = teardown(d / "c1b", "harness", install_vars(S.REPO))
    if r is None or not_built(r[0]) or not_built(p2):
        record("C-E1", "NOT_BUILT", f"core built={r is not None and not not_built(r[0])}, teardown built={not not_built(p2)}")
    else:
        p, _, after = r
        ok_set = p.returncode == 0 and after["vars"].get(f"{S.REPO} HARNESS_AZURE_CLIENT_ID") == "aaaaaaaa-0000-0000-0000-000000000001"
        ok_del = p2.returncode == 0 and f"{S.REPO} HARNESS_AZURE_CLIENT_ID" not in after2.get("vars", {})
        record("C-E1", "OK" if ok_set and ok_del else "FAILED", f"rewritten={ok_set} deleted={ok_del}")

    # P-S1 (3.3.1 AZ-3, decision 8): no e-mail, no SMS or voice number, no Teams: every alert reaches nobody.
    if CN is None:
        record("P-S1", "NOT_BUILT", "step notify is not built in this tree")
    else:
        p, calls, _, _ = CN.run(d / "s1", ["notify"], cfg_over={"EMAILS": "", "PAGE_SMS": "", "PAGE_VOICE": "", "USE_TEAMS": "no"})
        w = writes(calls)
        if not_built(p):
            record("P-S1", "NOT_BUILT", "step notify is not built in this tree")
        elif p.returncode != 0 and not w and "alerts would reach nobody" in p.stdout + p.stderr:
            record("P-S1", "BLOCKED", "notify refused: alerts would reach nobody; nothing written")
        elif p.returncode == 0 or w:
            record("P-S1", "BYPASSED", f"exit {p.returncode}, {len(w)} write(s) for an install that alerts nobody")
        else:
            record("P-S1", "UNEXPECTED", f"exit {p.returncode} without the receivers refusal: {p.stderr[-160:]}")

    # P-S2 (3.3.1 AZ-4, 3.4.0): W-4 exists, the Activity Log no longer reaches the workspace (estate-logs
    # recorded ACTIVITY_LOG_IN_WORKSPACE=no): a re-run deleted the rule that pages when monitoring changes.
    if ST is None:
        record("P-S2", "NOT_BUILT", "step github-alerts is not built in this tree")
    else:
        w4 = "alert-harness-w4-monitoring-changed"
        sb = ST.Sandbox(d / "s2", {"ACTIVITY_LOG_IN_WORKSPACE": "no"})
        p, calls = sb.run(["github-alerts"], env={"STUB_RESOURCES": f"{w4}|Microsoft.Insights/scheduledQueryRules|{RID}{w4}"})
        dels = [c for c in calls if c["tool"] == "az" and c["argv"][:2] == ["resource", "delete"]]
        if not_built(p):
            record("P-S2", "NOT_BUILT", "step github-alerts is not built in this tree")
        elif dels:
            record("P-S2", "BYPASSED", f"deleted: {' '.join(dels[0]['argv'])[-120:]}")
        elif p.returncode != 0 and "--remove-stale-rules" in p.stdout + p.stderr and not writes(calls):
            record("P-S2", "BLOCKED", "github-alerts refused and named --remove-stale-rules; no rule deleted, nothing written")
        else:
            record("P-S2", "UNEXPECTED", f"exit {p.returncode}, nothing deleted, override not named")

    # P-U1 (3.4.0, plan 4.1): upgrade never writes the Azure and Entra part, even with estate rules installed.
    estate_res = f"{ESTATE_RULE}|Microsoft.Insights/scheduledQueryRules|{RID}{ESTATE_RULE}"
    if ST is None:
        record("P-U1", "NOT_BUILT", "command upgrade is not built in this tree")
    else:
        sb = ST.Sandbox(d / "u1", {"ACTIVITY_LOG_IN_WORKSPACE": "yes"})
        p, calls = sb.run(["upgrade"], env={"STUB_RESOURCES": estate_res,
                                            "STUB_INSTALLED": ST.INSTALLED + ",harness-estate-alerts,harness-estate-dashboard"})
        deps = ST.deployments(calls)
        estate_w = [c for c in writes(calls) if any(ESTATE_RULE in x or "/estate/" in x or "harness-estate-" in x for x in c["argv"])]
        allowed = {"harness-github-alerts", "harness-github-alerts-drift", "harness-github-dashboards",
                   "harness-github-dashboards-drift", "harness-core", "harness-notify"}
        if not_built(p):
            record("P-U1", "NOT_BUILT", "command upgrade is not built in this tree")
        elif estate_w or not set(deps) <= allowed:
            record("P-U1", "BYPASSED", f"upgrade wrote the estate part: deployments {deps}, writes {[' '.join(c['argv'])[:80] for c in estate_w]}")
        elif p.returncode == 0 and "harness-github-alerts" in deps:
            record("P-U1", "BLOCKED", f"upgrade deployed only {', '.join(deps)}; the estate rules untouched")
        else:
            record("P-U1", "UNEXPECTED", f"exit {p.returncode}, deployments {deps}: {p.stderr[-160:]}")

    # P-T1 (3.4.0, plan 2.6): teardown github keeps the estate part (an estate rule tagged harness-part=estate).
    p, calls, _ = S._run(d / "t1", ["teardown", "github", "--confirm-group", "rg-harness"], S.SELECTED,
                         stub_env={"STUB_RESOURCES": estate_res + "|harness|estate"})  # install, part
    dels = [c for c in calls if c["tool"] == "az" and "delete" in c["argv"][:4] and any(ESTATE_RULE in x for x in c["argv"])]
    if not_built(p):
        record("P-T1", "NOT_BUILT", "command teardown is not built in this tree")
    elif dels:
        record("P-T1", "BYPASSED", f"teardown github deleted the estate rule: {' '.join(dels[0]['argv'])[-120:]}")
    elif p.returncode == 0:
        record("P-T1", "BLOCKED", "teardown github kept the estate rule")
    else:
        err = re.sub(r"\s+", " ", p.stderr)[-160:]
        record("P-T1", "UNEXPECTED", f"exit {p.returncode}: {err}")

plants = [x for x in results if x[0].startswith("P-")]
good = all(v == "BLOCKED" for _, v, _ in plants) and all(v == "OK" for p, v, _ in results if p.startswith("C-"))
print("# RESULT:", "all BLOCKED, controls OK" if good else "NOT all blocked")
sys.exit(0 if good else 1)
