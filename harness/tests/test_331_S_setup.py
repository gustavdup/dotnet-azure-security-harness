"""3.3.1, group S: harness/azure/setup.sh against stub az and gh (the sandbox of test_fix330_F_setup.py).

AZ-3 / decision 8: setup refuses an install whose page group has no SMS or voice number, or whose
notify group reaches nobody (no e-mail and no Teams), and any placeholder e-mail address; an
escalation with no backup number is a warning.
AZ-4: a re-run never deletes the W-4c / W-4b family when their source has gone; it refuses and names
the override (--remove-stale-rules).
AZ-5 / decision 10: no single-resource name adoption for an install from before 3.2.0.
AZ-6: a re-run with ESCALATION=yes never deploys the page group without the escalation receiver.
Item 4: dashboards <name>-action, <name>-health, <name>-activity (default security-harness-*).
Item 5: teardown deletes this install's harness-activity-log-<rg>-<ws> / harness-entra-<rg>-<ws>.
Item 17: --add-repo redeploys harness/azure/core/results.bicep so the missed-run rules list the new repo.
Item 18: stage A retries a failed Azure call once."""
from __future__ import annotations

import json

from test_fix330_F_setup import SELECTED, SUB, _run
from test_fix330_F_setup_exports import WS_ID

RG = "rg-harness"
RID = f"/subscriptions/{SUB}/resourceGroups/{RG}/providers/"
FAKE_MAIL = "oncall" + "@" + "harness-sandbox" + ".internal"
FAKE_SMS = "1" + ":" + "555" + "5550101"


def _writes(calls):
    out = []
    for c in calls:
        a = c["argv"]
        if c["tool"] == "az" and ("create" in a or "delete" in a or "put" in a):
            out.append(c)
        if c["tool"] == "gh" and (a[:2] in (["variable", "set"], ["variable", "delete"]) or "PUT" in a or "POST" in a):
            out.append(c)
    return out


def _deploys(calls, name):
    return [c for c in calls if c["tool"] == "az" and c["argv"][:3] == ["deployment", "group", "create"] and name in c["argv"]]


def _params(call):
    return {k: v["value"] for k, v in json.loads(call["param_files"][0]["text"])["parameters"].items()}


def _res(*items):
    return "\n".join(f"{n}|{t}|{RID}{t}/{n}|{tag}" for n, t, tag in items)


# ------------------------------------------------------------------------------------- AZ-3, decision 8

# ------------------------------------------------------------------------------------- AZ-6

# ------------------------------------------------------------------------------------- AZ-4

W4C = "alert-harness-w4c-activity-log-silent"
W4 = "alert-harness-w4-monitoring-changed"
W4B = "alert-harness-w4b-entra-audit-log-silent"
ACT_RULES = _res((W4C, "Microsoft.Insights/scheduledQueryRules", "harness"), (W4, "Microsoft.Insights/scheduledQueryRules", "harness"))


def _deleted_exports(calls):
    out = []
    for c in calls:
        a = c["argv"]
        if c["tool"] == "az" and a[:4] == ["monitor", "diagnostic-settings", "subscription", "delete"]:
            out.append(a[a.index("-n") + 1])
        if c["tool"] == "az" and a[:1] == ["rest"] and "delete" in a:
            out.append(next(x for x in a if "diagnosticSettings/" in x).split("diagnosticSettings/")[1].split("?")[0])
    return out


