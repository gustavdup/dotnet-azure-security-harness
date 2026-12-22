"""3.4.0 (G5): setup.sh teardown github|harness|all (plan 2.6, decision D4), against a stateful stub az.

The stub keeps the resource group in a JSON file (resources with their tags, deployment records,
identities and their credentials, role assignments, exports, the group's tags), so a test can see
exactly what a teardown deleted and what it left. Proves: each target selects by the tags
harness-install and harness-part, or by this install's exact names, never by a prefix and never a
resource of another install; the Azure and Entra part and every untagged resource survive github and
harness; the workspace, the action groups and the group stay while anything else is in the group;
the things without tags (records, drift records, role assignments, the table, the saved search, the
exports, the GitHub variables) are handled by exact name; bare teardown, a dry run and a missing
--confirm-group delete nothing; a listing that fails stops before any write. The 3.3.1 teardown tests
(test_fix330_F_setup_exports.py, test_331_S_setup.py, test_final_E_setup.py, test_layout.py) are
ported here."""
from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import pytest

import test_fix330_F_setup as S

ROOT = Path(__file__).resolve().parents[2]
QUESTIONS = json.loads((ROOT / "harness" / "azure" / "setup-questions.json").read_text())
RULES = QUESTIONS["rules"]
STEM = "harness"
RG = "rg-harness"
RID = f"/subscriptions/{S.SUB}/resourceGroups/{RG}/providers/"
WS_ID = RID + "Microsoft.OperationalInsights/workspaces/log-harness"
T_RULE = "Microsoft.Insights/scheduledQueryRules"
T_DASH = "Microsoft.Dashboard/dashboards"

# Inserted into the stub az of test_fix330_F_setup.py before its generic answers: a stateful group.
EXTRA = r'''
_st_path = os.path.join(d, "az-state.json")
_st = json.load(open(_st_path)) if os.path.exists(_st_path) else None
def _save():
    json.dump(_st, open(_st_path, "w"), indent=1)
def _arg(name, default=""):
    return a[a.index(name) + 1] if name in a else default
def _fail(msg="ERROR: (NotFound) not found", rc=3):
    print(msg, file=sys.stderr); sys.exit(rc)
def _fields(r, query):
    inner = query[query.index("[].[") + 4:query.rindex("]")]
    vals = []
    for f in [x.strip() for x in inner.split(",")]:
        if f.startswith("tags."):
            v = (r.get("tags") or {}).get(f[5:].strip('"'), "")
        else:
            v = r.get(f, "")
        vals.append("" if v is None else str(v))
    return "\t".join(vals)
def _rid(r):
    return "/subscriptions/%s/resourceGroups/rg-harness/providers/%s/%s" % (os.environ["STUB_SUB"], r["type"], r["name"])
if _st is not None:
    for f in _st.get("fail", []):
        if f in s:
            _fail("ERROR: forced failure", 1)
    res = _st["resources"]
    for r in res:
        r["id"] = _rid(r)
    _name = _arg("-n") or _arg("--name")
    if s.startswith("group show") and "tags" in q:
        if _st.get("group") is None: _fail("ERROR: (ResourceGroupNotFound)")
        out("\t".join(_st["group"].get(k, "") for k in ("managed-by", "harness-install")))
    if s.startswith("group show"):
        if _st.get("group") is None: _fail("ERROR: (ResourceGroupNotFound)")
        out("eastus" if "location" in q else "rg-harness")
    if s.startswith("group delete"):
        _st["group"] = None; _st["resources"] = []; _st["records"] = {}; _save(); out("")
    if s.startswith("resource list") and "--resource-type" in a and "resourceGroup!=" not in q:
        t = _arg("--resource-type").lower()
        hits = [r for r in res if r["type"].lower() == t]
        if "?name==" in q:
            n = q.split("?name=='")[1].split("'")[0]
            out(next((r["id"] for r in hits if r["name"] == n), ""))
        out("\n".join(_fields(r, q) for r in hits))
    if s.startswith("resource list") and "-g" in a:
        if _st.get("group") is None: _fail("ERROR: (ResourceGroupNotFound)")
        out("\n".join(_fields(r, q) for r in res))
    if s.startswith("resource list"):
        out("")
    if s.startswith("resource delete"):
        ids = a[a.index("--ids") + 1:]
        ids = [x for x in ids if not x.startswith("-")][:len(ids)]
        gone = {x.lower() for x in ids}
        _st["resources"] = [r for r in res if r["id"].lower() not in gone]; _save(); out("")
    if s.startswith("resource show") and "dashboardDefinitions" in s:
        _fail("ERROR: (ResourceNotFound) The Resource was not found.")
    if s.startswith("resource show"):
        r = next((r for r in res if r["name"] == _name), None)
        if r is None: _fail("ERROR: (ResourceNotFound) was not found")
        if "principalId" in q: out(r.get("principalId", ""))
        if "immutableId" in q: out(json.dumps({"id": r["id"], "immutableId": r.get("immutableId", ""), "endpoint": r.get("endpoint", "")}))
        out(r["id"])
    if s.startswith("rest --method get") and "/resources?" in s:
        out(json.dumps({"value": [{"id": r["id"], "name": r["name"], "type": r["type"], "tags": r.get("tags") or {},
                                   "createdTime": r.get("createdTime", "2026-01-01T00:00:00Z")} for r in res]}))
    if s.startswith("rest --method get") and "diagnosticSettings?" in s:
        out("\n".join("%s\t%s" % tuple(x) for x in _st.get("entra_exports", [])))
    if s.startswith("rest --method delete") and "diagnosticSettings/" in s:
        n = _arg("--url").split("diagnosticSettings/")[1].split("?")[0]
        _st["entra_exports"] = [x for x in _st.get("entra_exports", []) if x[0] != n]; _save(); out("")
    if s.startswith("monitor diagnostic-settings subscription list"):
        out("\n".join("%s\t%s" % tuple(x) for x in _st.get("sub_exports", [])))
    if s.startswith("monitor diagnostic-settings subscription show"):
        hit = [x for x in _st.get("sub_exports", []) if x[0] == _name]
        if not hit: _fail("ERROR: (ResourceNotFound) not found")
        out(hit[0][1])
    if s.startswith("monitor diagnostic-settings subscription delete"):
        _st["sub_exports"] = [x for x in _st.get("sub_exports", []) if x[0] != _name]; _save(); out("")
    if s.startswith("deployment group show") or s.startswith("deployment group delete"):
        recs = _st.setdefault("records", {})
        if _name not in recs or _st.get("group") is None:
            _fail("ERROR: (DeploymentNotFound) Deployment '%s' could not be found." % _name)
        if s.startswith("deployment group delete"):
            recs.pop(_name); _save(); out("")
        rec = recs[_name]
        if q == "properties.provisioningState": out("Succeeded")
        if q == "name": out(_name)
        if q.startswith("properties.outputs."):
            k = q.split(".")[2]
            if k == "baseline":
                if "baseline" not in rec: _fail("ERROR: (DeploymentNotFound) Deployment '%s' could not be found." % _name)
                out(json.dumps(rec["baseline"]))
            out(str(rec.get(k, "")))
        out("")
    if s.startswith("deployment group create"):
        p = {}
        for i, x in enumerate(a):
            if x == "-p" and i + 1 < len(a) and a[i + 1].startswith("@"):
                p.update({k: v["value"] for k, v in json.load(open(a[i + 1][1:]))["parameters"].items()})
            elif x == "-p" and i + 1 < len(a) and a[i + 1].startswith("tags="):
                p["tags"] = json.loads(a[i + 1][5:])
        _st.setdefault("records", {})[_name] = dict(_st.get("outputs", {}).get(_name, {}))
        if "baseline" in p:
            _st["records"][_name]["baseline"] = p["baseline"]
        # A deployment rewrites the resources it owns (by name) with the tags it was given.
        for n, t in _st.get("deploys", {}).get(_name, []):
            hit = [r for r in res if r["name"] == n]
            if not hit:
                hit = [{"name": n, "type": t, "createdTime": "2026-12-21T00:00:00Z"}]
                res.append(hit[0]); hit[0]["id"] = _rid(hit[0])
            for r in hit:
                r["tags"] = dict(p.get("tags") or {})
        _st.setdefault("deployed", []).append({"name": _name, "params": p}); _save(); out("Succeeded")
    if s.startswith("identity show"):
        i = _st.get("identities", {}).get(_name)
        if i is None: _fail("ERROR: (ResourceNotFound) was not found")
        if "clientId" in q: out(i["clientId"])
        if "principalId" in q: out(i["principalId"])
        out(json.dumps({"id": RID_ID + _name, **i}))
    if s.startswith("identity create"):
        _st.setdefault("identities", {}).setdefault(_name, {"clientId": "new-client", "principalId": "new-principal", "fics": []})
        for r in res:
            if r["name"] == _name:
                r["tags"] = dict(x.split("=", 1) for x in a[a.index("--tags") + 1:] if "=" in x and not x.startswith("-"))
        _save(); out("")
    if s.startswith("identity federated-credential list"):
        i = _st.get("identities", {}).get(_arg("--identity-name"))
        if i is None: _fail("ERROR: (ResourceNotFound) was not found")
        if "name" in q: out("\n".join("%s\t%s" % tuple(f) for f in i["fics"]))
        out("\n".join(f[1] for f in i["fics"]))
    if s.startswith("role assignment list") and "--all" in a:
        out("\n".join("%s\t%s" % tuple(x) for x in _st.get("me_roles", [])))
    if s.startswith("role assignment list"):
        p, sc = _arg("--assignee"), _arg("--scope")
        out("\n".join(x[1] for x in _st.get("roles", []) if x[0] == p and x[2] == sc))
    if s.startswith("role assignment delete"):
        p, sc = _arg("--assignee"), _arg("--scope")
        _st["roles"] = [x for x in _st.get("roles", []) if not (x[0] == p and x[2] == sc)]; _save(); out("")
    if s.startswith("monitor log-analytics workspace create"):
        for r in res:
            if r["name"] == _name and r["type"].endswith("/workspaces"):
                r["tags"] = dict(x.split("=", 1) for x in a[a.index("--tags") + 1:] if "=" in x and not x.startswith("-"))
        _save(); out("")
    if s.startswith("monitor log-analytics workspace delete"):
        _st["resources"] = [r for r in res if not (r["name"] == _name and r["type"].endswith("/workspaces"))]; _save(); out("")
    if s.startswith("monitor scheduled-query list"):
        sq = [r for r in res if r["type"] == "Microsoft.Insights/scheduledQueryRules"]
        if "[].name" in q: out("\n".join(r["name"] for r in sq))
        out(json.dumps([{"name": r["name"], "enabled": True, "criteria": r.get("criteria", {}), "tags": r.get("tags") or {}} for r in sq]))
    if s.startswith("monitor action-group list"):
        out(json.dumps([{"name": r["name"], "id": r["id"], "emailReceivers": r.get("receivers", [])} for r in res if r["type"] == "Microsoft.Insights/actionGroups"]))
    if s.startswith("monitor action-group show"):
        out("")
    if s.startswith("monitor log-analytics workspace show") and "location" in q:
        out("eastus")
    if s.startswith("ad signed-in-user show"):
        out("me-object-id")
'''
AZ = S.AZ.replace('if s.startswith("account show"):', EXTRA + 'if s.startswith("account show"):', 1).replace(
    "import json, os, stat, sys", "import json, os, stat, sys\nRID_ID = '/subscriptions/x/resourceGroups/rg-harness/providers/Microsoft.ManagedIdentity/userAssignedIdentities/'", 1)
assert AZ.count("_st_path") >= 2


def rule(suffix, part, install=STEM, typ=T_RULE):
    return {"name": f"alert-{STEM}-{suffix}", "type": typ, "tags": {"harness-install": install, "harness-part": part} if install else {}}


def res(name, typ, part=None, install=STEM, **extra):
    tags = {}
    if install:
        tags["harness-install"] = install
    if part:
        tags["harness-part"] = part
    return {"name": name, "type": typ, "tags": tags, **extra}


def install_state(estate=True, untagged=(), group=True, reader=True, escalation=True):
    """A full 3.4.0 install: core, notify, the GitHub part, the Azure and Entra part, the estate reader."""
    r = [res("log-harness", "Microsoft.OperationalInsights/workspaces", "core"),
         res("id-harness-github", "Microsoft.ManagedIdentity/userAssignedIdentities", "core"),
         res("dcr-harness-results", "Microsoft.Insights/dataCollectionRules", "core", immutableId="dcr-imm", endpoint="https://dce"),
         res("ag-harness-page", "Microsoft.Insights/actionGroups", "core"),
         res("ag-harness-page-backup", "Microsoft.Insights/actionGroups", "core"),
         res("ag-harness-notify", "Microsoft.Insights/actionGroups", "core"),
         res("logic-harness-teams", "Microsoft.Logic/workflows", "core"),
         res("logic-harness-escalation", "Microsoft.Logic/workflows", "core", principalId="esc-principal")]
    r += [rule(x, "core", typ="Microsoft.Insights/metricAlerts" if "run-failed" in x else T_RULE) for x in RULES["core"]]
    r += [rule(x, "github") for x in RULES["github"]]
    r += [res(f"security-harness-{k}", T_DASH, "github") for k in ("action-needed", "health", "prs-actions")]
    if reader:
        r.append(res("id-harness-estate-reader", "Microsoft.ManagedIdentity/userAssignedIdentities", "core"))
    if estate:
        r += [rule(x, "estate", typ="Microsoft.Insights/activityLogAlerts" if x == "w4c-activity-export-changed" else T_RULE)
              for x in RULES["estate"]]
        r.append(res("security-harness-azure-entra", T_DASH, "estate"))
        r.append(rule("v1-vpn-country-not-allowed", "estate"))
    r += list(untagged)
    ids = {"id-harness-github": {"clientId": "aaaaaaaa-0000-0000-0000-000000000001", "principalId": "gh-principal",
                                 "fics": [["github-o-app", "repo:o/app:environment:harness-main"]]}}
    roles = [["gh-principal", "Monitoring Metrics Publisher", RID + "Microsoft.Insights/dataCollectionRules/dcr-harness-results"]]
    if escalation:
        roles.append(["esc-principal", "Monitoring Reader", f"/subscriptions/{S.SUB}"])
    if reader:
        ids["id-harness-estate-reader"] = {"clientId": "reader-client", "principalId": "reader-principal",
                                           "fics": [["estate", "repo:o/harness:environment:harness-estate"]]}
        roles += [["reader-principal", "Monitoring Reader", f"/subscriptions/{S.SUB}"],
                  ["reader-principal", "Log Analytics Reader", WS_ID]]
    records = {n: {} for n in ("harness-core", "harness-notify", "harness-github-alerts", "harness-github-dashboards",
                               "harness-github-alerts-drift", "harness-github-dashboards-drift", "harness-core-reader")}
    records["harness-core"] = {"dcrEndpoint": "value-dcrEndpoint", "dcrImmutableId": "/subscriptions/x/resourceGroups/rg-harness/providers/Microsoft.Insights/x",
                               "dcrResourceId": RID + "Microsoft.Insights/dataCollectionRules/dcr-harness-results"}
    if estate:
        records.update({"harness-estate-alerts": {}, "harness-estate-dashboard": {}, "harness-estate-vpn": {}})
    return {"resources": r, "records": records, "identities": ids, "roles": roles,
            "group": {"managed-by": "harness-setup", "harness-install": STEM} if group else None,
            "sub_exports": [], "entra_exports": []}


CFG = {"AG_PAGE_NAME": "ag-harness-page", "AG_BACKUP_NAME": "ag-harness-page-backup", "AG_NOTIFY_NAME": "ag-harness-notify",
       "LOGIC_TEAMS_NAME": "logic-harness-teams", "LOGIC_ESCALATION_NAME": "logic-harness-escalation", "WORKSPACE_NAME": "log-harness",
       "IDENTITY_NAME": "id-harness-github", "DCR_NAME": "dcr-harness-results", "ESTATE_REPO": "o/harness", "ESCALATION": "yes",
       "ACTIVITY_LOG_IN_WORKSPACE": "yes"}


class Group:
    """One install in the stateful stub; runs setup.sh commands against it."""

    def __init__(self, tmp_path, state, cfg_over=None, repo_vars=None):
        self.tmp = tmp_path
        self.script, self.cfg, self.stub, self.bin = S._sandbox(tmp_path, S.SELECTED, ("branch:main",),
                                                                 cfg_over={**CFG, **(cfg_over or {})}, repo_vars=repo_vars)
        (self.bin / "az").write_text(AZ)
        self.save(state)

    def save(self, state):
        (self.stub / "az-state.json").write_text(json.dumps(state))

    @property
    def state(self):
        return json.loads((self.stub / "az-state.json").read_text())

    @property
    def gh(self):
        return json.loads((self.stub / "env.json").read_text())

    def names(self):
        return {r["name"] for r in self.state["resources"]}

    def run(self, args, yes=True, env=None, stdin=subprocess.DEVNULL):
        calls_file = self.stub / "calls.jsonl"
        start = len(calls_file.read_text().splitlines()) if calls_file.exists() else 0
        e = {"PATH": f"{self.bin}:/usr/bin:/bin", "HOME": str(self.tmp), "STUB_DIR": str(self.stub), "STUB_SUB": S.SUB,
             "STUB_TENANT": S.TENANT, "STUB_REPO": S.REPO, "LANG": "C", **(env or {})}
        cmd = ["bash", str(self.script), "--config", str(self.cfg)] + (["--yes"] if yes else []) + args
        p = subprocess.run(cmd, env=e, capture_output=True, text=True, stdin=stdin, timeout=300)
        calls = [json.loads(x) for x in calls_file.read_text().splitlines()[start:]] if calls_file.exists() else []
        return p, calls


def writes(calls):
    """Every call that changes something in Azure or GitHub."""
    out = []
    for c in calls:
        a = c["argv"]
        if c["tool"] == "az" and any(v in a for v in ("create", "delete", "put", "update", "set")):
            out.append(c)
        if c["tool"] == "gh" and (a[:2] in (["variable", "set"], ["variable", "delete"]) or "PUT" in a or "POST" in a):
            out.append(c)
    return out


def deleted_ids(calls):
    return " ".join(" ".join(c["argv"]) for c in calls if c["tool"] == "az" and c["argv"][:2] == ["resource", "delete"])


def records_deleted(calls):
    return {c["argv"][c["argv"].index("-n") + 1] for c in calls if c["argv"][:3] == ["deployment", "group", "delete"]}


def install_vars(repo):
    v = {"HARNESS_AZURE_CLIENT_ID": "aaaaaaaa-0000-0000-0000-000000000001", "HARNESS_AZURE_TENANT_ID": S.TENANT, "HARNESS_AZURE_SUBSCRIPTION_ID": S.SUB,
         "AZURE_MONITOR_DCR_ENDPOINT": "value-dcrEndpoint",
         "AZURE_MONITOR_DCR_ID": "/subscriptions/x/resourceGroups/rg-harness/providers/Microsoft.Insights/x", "HARNESS_AZURE_SCHEMA": "3"}
    return {f"{repo} {k}": x for k, x in v.items()}


GITHUB = {f"alert-harness-{x}" for x in RULES["github"]} | {"security-harness-action-needed", "security-harness-health", "security-harness-prs-actions"}
ESTATE = {f"alert-harness-{x}" for x in RULES["estate"]} | {"security-harness-azure-entra", "alert-harness-v1-vpn-country-not-allowed"}
HOLD = {"log-harness", "ag-harness-page", "ag-harness-page-backup", "ag-harness-notify", "logic-harness-teams",
        "logic-harness-escalation"} | {f"alert-harness-{x}" for x in RULES["core"]}


# ------------------------------------------------------------------------------------------- D4

def test_bare_teardown_names_the_three_targets_reads_nothing_and_deletes_nothing(tmp_path):
    g = Group(tmp_path, install_state())
    p, calls = g.run(["teardown"], yes=False)
    assert p.returncode == 0, p.stdout + p.stderr
    for t in ("teardown github", "teardown harness", "teardown all", "plan teardown github|harness|all"):
        assert t in p.stdout
    assert "Nothing deleted." in p.stdout and writes(calls) == []
    assert not [c for c in calls if c["argv"][:2] in (["resource", "list"], ["group", "delete"])]
    assert g.names() == {r["name"] for r in install_state()["resources"]}


@pytest.mark.parametrize("target", ["github", "harness", "all"])
def test_dry_run_and_plan_delete_nothing_and_never_prompt(tmp_path, target):
    g = Group(tmp_path, install_state())
    for args in (["teardown", target, "--dry-run"], ["plan", "teardown", target]):
        p, calls = g.run(args, yes=False)
        assert p.returncode == 0, p.stdout + p.stderr
        assert "Dry run: nothing deleted." in p.stdout and writes(calls) == []


def test_unattended_teardown_needs_the_group_name(tmp_path):
    g = Group(tmp_path, install_state())
    p, calls = g.run(["teardown", "github"])
    assert p.returncode != 0 and "--confirm-group rg-harness" in p.stderr and writes(calls) == []
    p, calls = g.run(["teardown", "all", "--confirm-group", "not-this-group"])
    assert p.returncode != 0 and writes(calls) == []
    p, calls = g.run(["teardown", "all"], yes=False)                  # no terminal: not confirmed
    assert p.returncode != 0 and writes(calls) == []


def test_teardown_stops_when_the_resource_listing_fails(tmp_path):
    st = install_state()
    st["fail"] = ["resource list"]
    g = Group(tmp_path, st, repo_vars=install_vars(S.REPO))
    p, calls = g.run(["teardown", "all", "--confirm-group", RG])
    assert p.returncode != 0 and "ould not list the resources in rg-harness" in p.stderr
    assert writes(calls) == [] and g.gh["vars"] == install_vars(S.REPO)


def test_unattended_run_without_a_subscription_stops_before_any_group_call(tmp_path):
    g = Group(tmp_path, install_state(), cfg_over={"SUBSCRIPTION_ID": None})
    p, calls = g.run(["teardown", "all", "--confirm-group", RG])
    assert p.returncode != 0 and "SUBSCRIPTION_ID is missing" in p.stderr
    assert not [c for c in calls if c["tool"] == "az" and (c["argv"][:1] == ["group"] or "delete" in c["argv"])]


# ------------------------------------------------------------------------------------------- github

def test_teardown_github_removes_only_the_github_part_and_its_records(tmp_path):
    team_rule = res("alert-harness-team-errors", T_RULE, None, install="")          # the team's own, no tag
    g = Group(tmp_path, install_state(untagged=[team_rule]), repo_vars=install_vars(S.REPO))
    p, calls = g.run(["teardown", "github", "--confirm-group", RG])
    assert p.returncode == 0, p.stdout + p.stderr
    left = g.names()
    assert not (GITHUB & left)
    assert ESTATE <= left and HOLD <= left and "id-harness-github" in left and "alert-harness-team-errors" in left
    assert records_deleted(calls) == {"harness-github-alerts", "harness-github-dashboards",
                                      "harness-github-alerts-drift", "harness-github-dashboards-drift"}
    assert g.state["group"] is not None and not [c for c in calls if c["argv"][:2] == ["group", "delete"]]
    assert not [c for c in calls if c["tool"] == "gh" and "delete" in c["argv"]]               # variables stay
    assert not [c for c in calls if c["argv"][:3] == ["role", "assignment", "delete"]]


def test_teardown_github_also_removes_the_331_dashboards_by_exact_name(tmp_path):
    old = [res("security-harness-action", T_DASH, None), res("security-harness-activity", T_DASH, None),
           res("security-harness-actions-team", T_DASH, None, install="")]          # a team dashboard with a similar name
    g = Group(tmp_path, install_state(untagged=old))
    p, _ = g.run(["teardown", "github", "--confirm-group", RG])
    assert p.returncode == 0, p.stdout + p.stderr
    left = g.names()
    assert "security-harness-action" not in left and "security-harness-activity" not in left
    assert "security-harness-actions-team" in left


def test_selection_is_by_tag_or_exact_name_never_a_prefix_or_another_install(tmp_path):
    other = [res("alert-harness-api-latency", "Microsoft.Insights/metricAlerts", None, install=""),
             res("alert-harness-repo-nightly-missed-copy", T_RULE, None, install=""),
             res("alert-harness-w6-exploited-vulnerability", T_RULE, "github", install="harness-two")]   # another install's tag
    st = install_state(untagged=[])
    st["resources"] = [r for r in st["resources"] if r["name"] != "alert-harness-w6-exploited-vulnerability"] + other
    # An untagged rule with this install's exact name is the harness's (tags lost or edited).
    st["resources"].append(res("alert-harness-main-verdict-failed", T_RULE, None, install=""))
    st["resources"] = [r for r in st["resources"] if not (r["name"] == "alert-harness-main-verdict-failed" and r["tags"])]
    g = Group(tmp_path, st)
    p, calls = g.run(["teardown", "github", "--confirm-group", RG])
    assert p.returncode == 0, p.stdout + p.stderr
    d = deleted_ids(calls)
    assert "/alert-harness-main-verdict-failed" in d
    for kept in ("alert-harness-api-latency", "alert-harness-repo-nightly-missed-copy", "alert-harness-w6-exploited-vulnerability"):
        assert kept in g.names(), kept
    assert "another install" in p.stdout and "not the harness's" in p.stdout


def test_a_resource_of_this_install_without_a_part_is_listed_and_kept(tmp_path):
    g = Group(tmp_path, install_state(untagged=[res("st-harness-extra", "Microsoft.Storage/storageAccounts", None)]))
    p, _ = g.run(["teardown", "all", "--confirm-group", RG])
    assert p.returncode == 0, p.stdout + p.stderr
    assert "st-harness-extra" in g.names() and "from before 3.4.0: kept, delete by hand" in p.stdout
    assert g.state["group"] is not None


# ------------------------------------------------------------------------------------------- harness

def test_teardown_harness_keeps_the_estate_part_and_what_it_pages_through(tmp_path):
    vars_ = {**install_vars(S.REPO), "o/harness AZURE_ESTATE_CLIENT_ID": "reader-client"}
    g = Group(tmp_path, install_state(), repo_vars=vars_)
    p, calls = g.run(["teardown", "harness", "--confirm-group", RG])
    assert p.returncode == 0, p.stdout + p.stderr
    left = g.names()
    assert not (GITHUB & left) and ESTATE <= left
    assert HOLD <= left                                                        # the estate rules page through these
    assert "id-harness-github" not in left and "id-harness-estate-reader" not in left
    assert "Kept while other resources stay in the group" in p.stdout
    # 3.4.0 S7: the kept escalation writes its delivery rows through the DCR into HarnessResults_CL and
    # page-not-acknowledged reads them: the DCR and the table stay with it; its role stays too.
    assert "dcr-harness-results" in left and "page nobody acknowledges still escalates" in p.stdout
    assert not [c for c in calls if c["argv"][:4] == ["monitor", "log-analytics", "workspace", "table"] and "HarnessResults_CL" in c["argv"]]
    roles = g.state["roles"]
    assert ["esc-principal", "Monitoring Reader", f"/subscriptions/{S.SUB}"] in roles
    assert not [r for r in roles if r[0] == "reader-principal"]               # ARM keeps them: deleted explicitly
    assert "--role Reader --scope /providers/Microsoft.aadiam" in p.stdout and "Global Administrator" in p.stdout
    assert "harness-core-reader" in records_deleted(calls)
    assert not {"harness-core", "harness-notify"} & records_deleted(calls)     # round 3 N4: held, so kept
    assert "harness-estate-alerts" not in records_deleted(calls)
    gone = {k for k in vars_ if k not in g.gh["vars"]}
    assert f"{S.REPO} HARNESS_AZURE_CLIENT_ID" in gone and f"{S.REPO} HARNESS_AZURE_SCHEMA" in gone
    assert "o/harness AZURE_ESTATE_CLIENT_ID" in gone
    assert g.state["group"] is not None


def test_teardown_harness_without_escalation_deletes_the_dcr_and_the_table(tmp_path):
    # round 2 S6: no escalation Logic App in the group (what exists decides, not ESCALATION in setup.env)
    st = install_state()
    st["resources"] = [r for r in st["resources"] if r["name"] != "logic-harness-escalation"]
    g = Group(tmp_path, st, cfg_over={"ESCALATION": "no"})
    p, calls = g.run(["teardown", "harness", "--confirm-group", RG])
    assert p.returncode == 0, p.stdout + p.stderr
    assert "dcr-harness-results" not in g.names()
    assert [c for c in calls if c["argv"][:4] == ["monitor", "log-analytics", "workspace", "table"] and "HarnessResults_CL" in c["argv"]]


def test_teardown_harness_keeps_the_workspace_while_this_installs_export_sends_to_it(tmp_path):
    """3.4.0 S6: no estate resource in the group, but estate-logs created the Activity Log export to the
    workspace. teardown harness keeps the group, the workspace and what pages from it, and says why."""
    st = install_state(estate=False)
    st["sub_exports"] = [["diag-harness-activity-log", WS_ID]]
    # round 2 S6: the export in Azure decides, not ACTIVITY_LOG_EXPORT in setup.env
    g = Group(tmp_path, st, cfg_over={"ACTIVITY_LOG_EXPORT": "no"})
    p, calls = g.run(["teardown", "harness", "--confirm-group", RG])
    assert p.returncode == 0, p.stdout + p.stderr
    assert not [c for c in calls if c["argv"][:2] == ["group", "delete"]] and g.state["group"] is not None
    assert not [c for c in calls if c["argv"][:4] == ["monitor", "log-analytics", "workspace", "delete"]]
    assert "log-harness" in g.names() and "diag-harness-activity-log still sends to log-harness" in p.stdout
    assert "teardown all removes the ones this install created" in p.stdout


def test_an_answer_without_an_export_in_azure_does_not_keep_the_group(tmp_path):
    """round 2 S6: ACTIVITY_LOG_EXPORT=yes in setup.env but no export in Azure: nothing holds the group."""
    g = Group(tmp_path, install_state(estate=False), cfg_over={"ACTIVITY_LOG_EXPORT": "yes"})
    p, calls = g.run(["teardown", "harness", "--confirm-group", RG])
    assert p.returncode == 0, p.stdout + p.stderr
    assert g.state["group"] is None


def test_the_dcr_stays_with_a_held_escalation_whatever_setup_env_says(tmp_path):
    """round 2 S6 (round 1 S7): ESCALATION=no in setup.env while the escalation Logic App exists and is held."""
    g = Group(tmp_path, install_state(), cfg_over={"ESCALATION": "no"})
    p, calls = g.run(["teardown", "harness", "--confirm-group", RG])
    assert p.returncode == 0, p.stdout + p.stderr
    assert "logic-harness-escalation" in g.names() and "dcr-harness-results" in g.names()
    assert not [c for c in calls if c["argv"][:4] == ["monitor", "log-analytics", "workspace", "table"] and "HarnessResults_CL" in c["argv"]]


@pytest.mark.parametrize("target", ["harness", "all"])
def test_an_export_listing_that_fails_keeps_the_workspace_and_the_group(tmp_path, target):
    """round 2 S7: the Entra listing fails. Nothing tells whether an export sends to the workspace, so the
    workspace and the group stay, and the plan says how to check and delete by hand."""
    st = install_state(estate=(target == "all"))
    st["fail"] = ["diagnosticSettings?"]
    g = Group(tmp_path, st)
    p, calls = g.run(["teardown", target, "--confirm-group", RG])
    # round 3 R3-2: the run says it is not complete (exit 3), never "done"
    assert p.returncode == 3, p.stdout + p.stderr
    assert f"Teardown {target}: not complete" in p.stdout and f"Teardown {target} done" not in p.stdout
    assert not [c for c in calls if c["argv"][:2] == ["group", "delete"]] and g.state["group"] is not None
    assert not [c for c in calls if c["argv"][:4] == ["monitor", "log-analytics", "workspace", "delete"]]
    assert "log-harness" in g.names() and "could not read the Entra diagnostic settings" in p.stdout
    # round 3 R3-1: the by-hand group delete only for all; harness says to run again with the rights
    assert (f"az group delete -n {RG}" in p.stdout) is (target == "all")
    assert ("run this teardown again" in p.stdout) is (target == "harness")


def test_teardown_all_keeps_the_group_for_another_teams_export_to_the_workspace(tmp_path):
    """round 2 S7: an export this install did not create sends to the workspace: teardown all keeps it."""
    st = install_state()
    st["sub_exports"] = [["diag-platform-activity", WS_ID]]
    g = Group(tmp_path, st)
    p, calls = g.run(["teardown", "all", "--confirm-group", RG])
    assert p.returncode == 0, p.stdout + p.stderr
    assert g.state["group"] is not None and "log-harness" in g.names()
    assert g.state["sub_exports"] == [["diag-platform-activity", WS_ID]]
    assert "diag-platform-activity still sends to log-harness (this install did not create it)" in p.stdout


def test_teardown_all_deletes_this_installs_export_even_when_setup_env_says_no(tmp_path):
    st = install_state()
    st["sub_exports"] = [["diag-harness-activity-log", WS_ID]]
    g = Group(tmp_path, st, cfg_over={"ACTIVITY_LOG_EXPORT": "no"})
    p, calls = g.run(["teardown", "all", "--confirm-group", RG])
    assert p.returncode == 0, p.stdout + p.stderr
    assert g.state["sub_exports"] == [] and g.state["group"] is None


def test_teardown_harness_with_nothing_else_left_deletes_the_group(tmp_path):
    g = Group(tmp_path, install_state(estate=False))
    p, calls = g.run(["teardown", "harness", "--confirm-group", RG])
    assert p.returncode == 0, p.stdout + p.stderr
    assert [c for c in calls if c["argv"][:2] == ["group", "delete"]] and g.state["group"] is None
    ws = [c for c in calls if c["argv"][:4] == ["monitor", "log-analytics", "workspace", "delete"]]
    assert ws and "--force" in ws[0]["argv"]


def test_a_group_setup_did_not_create_is_kept(tmp_path):
    st = install_state(estate=False)
    st["group"] = {"managed-by": "", "harness-install": ""}
    g = Group(tmp_path, st)
    p, calls = g.run(["teardown", "harness", "--confirm-group", RG])
    assert p.returncode == 0, p.stdout + p.stderr
    assert not [c for c in calls if c["argv"][:2] == ["group", "delete"]] and "setup did not create it" in p.stdout
    assert g.names() == set()                                                 # every harness resource went


def test_variables_that_are_not_this_installs_are_kept(tmp_path):
    foreign = "99999999-8888-7777-6666-555555555555"
    st = install_state()
    st["identities"]["id-harness-github"]["fics"].append(["github-o-svc", "repo:o/svc:environment:harness-main"])
    vars_ = {**install_vars(S.REPO), f"{S.REPO} HARNESS_AZURE_CLIENT_ID": foreign,
             **install_vars("o/svc"), "o/svc AZURE_MONITOR_DCR_ID": "dcr-of-another-install",
             # 4.0.0: a repo's own azure/login name, even with this install's value, is never the harness's.
             "o/svc AZURE_CLIENT_ID": "aaaaaaaa-0000-0000-0000-000000000001"}
    g = Group(tmp_path, st, repo_vars=vars_)
    p, calls = g.run(["teardown", "harness", "--confirm-group", RG])
    assert p.returncode == 0, p.stdout + p.stderr
    after = g.gh["vars"]
    assert after[f"{S.REPO} HARNESS_AZURE_CLIENT_ID"] == foreign and "HARNESS_AZURE_CLIENT_ID on o/app: kept" in p.stdout
    assert f"{S.REPO} AZURE_MONITOR_DCR_ID" not in after and f"{S.REPO} HARNESS_AZURE_SCHEMA" not in after
    assert "o/svc AZURE_MONITOR_DCR_ID" in after and "o/svc HARNESS_AZURE_SCHEMA" in after    # another install's DCR
    assert "o/svc HARNESS_AZURE_CLIENT_ID" not in after                                               # every connected repo
    assert after["o/svc AZURE_CLIENT_ID"] == "aaaaaaaa-0000-0000-0000-000000000001"
    assert not [c for c in calls if c["tool"] == "gh" and c["argv"][:1] == ["variable"] and c["argv"][2:3] == ["AZURE_CLIENT_ID"]]


def test_keep_github_keeps_every_variable(tmp_path):
    g = Group(tmp_path, install_state(), repo_vars=install_vars(S.REPO))
    p, calls = g.run(["teardown", "harness", "--confirm-group", RG, "--keep-github"])
    assert p.returncode == 0, p.stdout + p.stderr
    assert g.gh["vars"] == install_vars(S.REPO)


# ------------------------------------------------------------------------------------------- all

def test_teardown_all_removes_the_estate_part_and_the_group(tmp_path):
    st = install_state()
    st["sub_exports"] = [["diag-harness-activity-log", WS_ID]]
    g = Group(tmp_path, st, cfg_over={"ACTIVITY_LOG_EXPORT": "yes", "ACTIVITY_LOG_SETTING": "diag-harness-activity-log"})
    p, calls = g.run(["teardown", "all", "--confirm-group", RG])
    assert p.returncode == 0, p.stdout + p.stderr
    assert g.state["group"] is None and g.state["sub_exports"] == []
    # Subscription-scope assignments outlive the group: deleted explicitly (escalation and reader).
    assert [r for r in g.state["roles"] if "/resourceGroups/rg-harness" not in r[2]] == []


def test_teardown_all_keeps_the_group_and_action_groups_for_an_untagged_resource(tmp_path):
    team = res("alert-team-latency", "Microsoft.Insights/metricAlerts", None, install="")
    g = Group(tmp_path, install_state(untagged=[team]))
    p, calls = g.run(["teardown", "all", "--confirm-group", RG])
    assert p.returncode == 0, p.stdout + p.stderr
    left = g.names()
    assert not (ESTATE & left) and not (GITHUB & left) and "alert-team-latency" in left and HOLD <= left
    assert g.state["group"] is not None
    saved = [c for c in calls if c["argv"][:4] == ["monitor", "log-analytics", "workspace", "saved-search"]]
    assert saved and "harness-signin-function" in saved[0]["argv"]           # no ARM tags: by exact name
    assert {"harness-estate-alerts", "harness-estate-dashboard", "harness-estate-vpn"} <= records_deleted(calls)


def test_teardown_deletes_only_exports_this_install_created(tmp_path):
    central, platform = "diag-entra-central", "diag-platform-activity"
    over = {"ENTRA_EXPORT": "yes", "ACTIVITY_LOG_EXPORT": "yes", "ENTRA_SETTING": central, "ACTIVITY_LOG_SETTING": platform}
    st = install_state(untagged=[res("x-team", "Microsoft.Insights/metricAlerts", None, install="")])
    st["entra_exports"], st["sub_exports"] = [[central, WS_ID]], [[platform, WS_ID]]
    g = Group(tmp_path / "foreign", st, cfg_over=over)
    p, _ = g.run(["teardown", "all", "--confirm-group", RG])
    assert p.returncode == 0, p.stdout + p.stderr
    assert g.state["entra_exports"] == [[central, WS_ID]] and g.state["sub_exports"] == [[platform, WS_ID]]
    assert f"{central}: kept, this install did not create it" in p.stdout
    g = Group(tmp_path / "own", st, cfg_over={**over, "ENTRA_SETTING_CREATED": "yes", "ACTIVITY_LOG_SETTING_CREATED": "yes"})
    p, _ = g.run(["teardown", "all", "--confirm-group", RG])
    assert p.returncode == 0 and g.state["entra_exports"] == [] and g.state["sub_exports"] == []
    other_ws = WS_ID.replace("log-harness", "log-other")
    st["entra_exports"], st["sub_exports"] = [[central, other_ws]], [[platform, other_ws]]
    g = Group(tmp_path / "elsewhere", st, cfg_over={**over, "ENTRA_SETTING_CREATED": "yes", "ACTIVITY_LOG_SETTING_CREATED": "yes"})
    p, _ = g.run(["teardown", "all", "--confirm-group", RG])
    assert p.returncode == 0 and len(g.state["sub_exports"]) == 1 and "sends to another workspace" in p.stdout


def test_an_existing_workspace_is_never_deleted(tmp_path):
    g = Group(tmp_path, install_state(estate=False), cfg_over={"WORKSPACE_MODE": "existing", "WORKSPACE_ID": WS_ID})
    p, calls = g.run(["teardown", "all", "--confirm-group", RG])
    assert p.returncode == 0, p.stdout + p.stderr
    assert "log-harness" in g.names() and g.state["group"] is not None
    assert not [c for c in calls if c["argv"][:4] == ["monitor", "log-analytics", "workspace", "delete"]]


def test_deletes_live_only_in_teardown_and_the_stale_rule_overrides():
    azure = ROOT / "harness" / "azure"
    allowed = {"steps/teardown.sh", "lib/exports.sh", "steps/github-alerts.sh"}
    for f in [azure / "setup.sh"] + sorted((azure / "lib").glob("*.sh")) + sorted((azure / "steps").glob("*.sh")):
        rel = str(f.relative_to(azure))
        code = "\n".join(l for l in f.read_text().splitlines() if not l.lstrip().startswith("#"))
        found = [x for x in ("az resource delete", "az group delete", "--mode Complete", "az tag ") if x in code]
        if rel in allowed:
            assert "az tag " not in code and "--mode Complete" not in code, rel
        else:
            assert found == [], (rel, found)
    td = (azure / "steps" / "teardown.sh").read_text()
    assert "az group delete" in td and "az resource delete" in td


@pytest.mark.parametrize("key,bad", [("DCR_NAME", "x' || name!='"), ("IDENTITY_NAME", "id x"), ("DASHBOARD_NAME", "a'b"),
                                     ("SUBSCRIPTION_ID", "0000 --help"), ("AG_PAGE_NAME", "ag x")])
def test_names_that_could_change_a_query_are_refused_before_any_write(tmp_path, key, bad):
    for i, args in enumerate((["teardown", "all", "--confirm-group", RG], ["status"])):
        g = Group(tmp_path / str(i), install_state(), cfg_over={key: bad})
        p, calls = g.run(args)
        assert p.returncode != 0 and f"{key} in" in p.stderr and "not valid" in p.stderr, (args, p.stderr)
        assert writes(calls) == []


# ------------------------------------------------------------------------------------- round 3 (G17)

def test_r3_1_a_harness_teardown_that_keeps_the_estate_part_never_prints_the_group_delete(tmp_path):
    """round 3 R3-1: the Entra listing fails on a full install. The Azure and Entra part stays, so the
    plan never tells the person to delete the group by hand (that deletes what they chose to keep),
    and the reason names the resources that stay first."""
    st = install_state()
    st["fail"] = ["diagnosticSettings?"]
    g = Group(tmp_path, st)
    p, calls = g.run(["plan", "teardown", "harness"])
    assert p.returncode == 0, p.stdout + p.stderr
    assert "az group delete" not in p.stdout and "run this teardown again as" in p.stdout
    assert "kept (it also holds resources that stay; also could not read the Entra" in p.stdout
    p, calls = g.run(["teardown", "harness", "--confirm-group", RG])
    assert p.returncode == 0 and "Teardown harness done." in p.stdout, p.stdout + p.stderr   # not "not complete": the estate part keeps it anyway


def test_r3_1_all_with_an_untagged_resource_never_prints_the_group_delete(tmp_path):
    st = install_state(untagged=[res("other-team-app", "Microsoft.Web/sites")])
    st["fail"] = ["diagnosticSettings?"]
    g = Group(tmp_path, st)
    p, calls = g.run(["plan", "teardown", "all"])
    assert p.returncode == 0, p.stdout + p.stderr
    assert "az group delete" not in p.stdout and "run this teardown again as" in p.stdout


def test_r3_2_github_only_install_without_read_rights_ends_not_complete(tmp_path):
    """round 3 R3-2: both listings fail on a GitHub-only install: the workspace and the group stay, the
    run ends "not complete" with exit 3, the second run too."""
    st = install_state(estate=False, reader=False)
    st["fail"] = ["diagnosticSettings?", "monitor diagnostic-settings subscription list"]
    g = Group(tmp_path, st, cfg_over={"ACTIVITY_LOG_EXPORT": "no", "ENTRA_EXPORT": "no"})
    for _ in range(2):
        p, calls = g.run(["teardown", "harness", "--confirm-group", RG])
        assert p.returncode == 3, p.stdout + p.stderr
        assert "Teardown harness: not complete, the workspace log-harness and the group rg-harness were kept" in p.stdout
        assert "done." not in p.stdout and g.state["group"] is not None and "log-harness" in g.names()


def test_r3_3_a_failed_delete_of_this_installs_export_stops_before_anything_else(tmp_path):
    """round 3 R3-3: this install's own export could not be deleted. Nothing else is deleted (the
    workspace and the group stay, so the export does not point at a deleted workspace); exit 3 and the
    by-hand delete command."""
    st = install_state()
    st["sub_exports"] = [["diag-harness-activity-log", WS_ID]]
    st["fail"] = ["monitor diagnostic-settings subscription delete"]
    g = Group(tmp_path, st)
    before = g.names()
    p, calls = g.run(["teardown", "all", "--confirm-group", RG])
    assert p.returncode == 3, p.stdout + p.stderr
    assert "STOPPED" in p.stdout and "Nothing but the" in p.stdout and "done." not in p.stdout
    assert f'az monitor diagnostic-settings subscription delete --subscription {S.SUB} -n "diag-harness-activity-log" --yes' in p.stdout
    assert g.state["group"] is not None and g.names() == before
    deletes = [c for c in writes(calls) if "delete" in c["argv"]]
    assert [c["argv"][:4] for c in deletes] == [["monitor", "diagnostic-settings", "subscription", "delete"]]


def test_r3_3_an_entra_delete_that_fails_stops_too(tmp_path):
    st = install_state()
    entra = "diag-harness-entra-audit-" + S.SUB[:4]
    st["entra_exports"] = [[entra, WS_ID]]
    st["fail"] = ["--method delete"]
    g = Group(tmp_path, st)
    p, calls = g.run(["teardown", "all", "--confirm-group", RG])
    assert p.returncode == 3 and "STOPPED" in p.stdout, p.stdout + p.stderr
    assert f"diagnosticSettings/{entra}?api-version" in p.stdout
    assert g.state["group"] is not None and not deleted_ids(calls)


def test_r3_n3_an_export_name_with_a_space_is_handled_whole(tmp_path):
    """round 3 N3: one name per line, so another team's export whose name has a space is read whole
    (kept, not split into two names that are each "not found")."""
    st = install_state()
    st["sub_exports"] = [["Platform activity", WS_ID]]
    g = Group(tmp_path, st)
    p, calls = g.run(["teardown", "all", "--confirm-group", RG])
    assert p.returncode == 0, p.stdout + p.stderr
    assert "Platform activity: kept, this install did not create it" in p.stdout
    assert "Platform: not found" not in p.stdout and "activity: not found" not in p.stdout
    assert g.state["sub_exports"] == [["Platform activity", WS_ID]] and g.state["group"] is not None


def test_r3_n2_the_plan_names_every_export_to_the_workspace_not_two_fixed_names(tmp_path):
    g = Group(tmp_path, install_state())
    p, calls = g.run(["plan", "teardown", "all"])
    assert p.returncode == 0, p.stdout + p.stderr
    assert "every one that sends to log-harness and that this install created" in p.stdout
    assert "harness-activity-log and Entra export harness-entra" not in p.stdout


def test_r3_n4_a_held_teardown_keeps_the_core_and_notify_records(tmp_path):
    """round 3 N4: the core resources stay (held for the estate part), so their deployment records stay
    and status still shows core and notify installed."""
    g = Group(tmp_path, install_state())
    p, calls = g.run(["teardown", "harness", "--confirm-group", RG])
    assert p.returncode == 0, p.stdout + p.stderr
    gone = records_deleted(calls)
    assert not gone & {"harness-core", "harness-notify", "harness-notify-drift"}, gone
    assert {"harness-github-alerts", "harness-github-dashboards"} <= gone
    assert "harness-core" in g.state["records"] and "harness-notify" in g.state["records"]
    assert "Deployment records of core and notify: kept with the held resources" in p.stdout


def test_r3_n4_with_nothing_held_the_core_records_go(tmp_path):
    g = Group(tmp_path, install_state(estate=False), cfg_over={"ESCALATION": "no"})
    st = g.state; st["group"] = {"managed-by": "", "harness-install": ""}; g.save(st)   # group kept, nothing held
    p, calls = g.run(["teardown", "harness", "--confirm-group", RG])
    assert p.returncode == 0, p.stdout + p.stderr
    assert {"harness-core", "harness-notify"} <= records_deleted(calls)


def test_teardown_keeps_tenant_and_subscription_on_a_repo_another_install_owns(tmp_path):
    # FXR2 SETUP-7: same tenant and subscription, but the repo's client id and DCR id are another install's.
    vars_ = install_vars(S.REPO)
    vars_[f"{S.REPO} HARNESS_AZURE_CLIENT_ID"] = "bbbbbbbb-0000-0000-0000-000000000002"
    vars_[f"{S.REPO} AZURE_MONITOR_DCR_ID"] = "/subscriptions/x/resourceGroups/rg-harness/providers/Microsoft.Insights/other-install"
    g = Group(tmp_path, install_state(), repo_vars=vars_)
    p, _calls = g.run(["teardown", "harness", "--confirm-group", RG])
    assert p.returncode == 0, p.stdout + p.stderr
    for v in ("HARNESS_AZURE_TENANT_ID", "HARNESS_AZURE_SUBSCRIPTION_ID", "HARNESS_AZURE_CLIENT_ID", "AZURE_MONITOR_DCR_ID"):
        assert f"{S.REPO} {v}" in g.gh["vars"], v
    assert "HARNESS_AZURE_TENANT_ID on" in p.stdout and "not this install" in p.stdout
