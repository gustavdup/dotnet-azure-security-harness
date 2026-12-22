"""3.4.0 (G5): the parts as a whole, and the read-only commands status, doctor and access.

Proves: the rule lists of setup-questions.json are exactly the suffixes the templates create, with no
rule in two parts; every template that creates a taggable resource takes a tags parameter; status
shows each step's state with the next step to run (resumable, D15), the per-part counts, what is not
the harness's, the federated credentials, the dashboard links and the estate reader's object id, and
writes nothing (a snapshot holds no contact); doctor reads the rights and writes nothing; access check
lists every role setup added to its identities (core-reader's included) and the person's roles added
since the snapshot."""
from __future__ import annotations

import json
import re
import stat
import subprocess
import sys
from pathlib import Path

import test_340_teardown as T

ROOT = Path(__file__).resolve().parents[2]
AZURE = ROOT / "harness" / "azure"
RULES = T.RULES


def suffixes(path):
    text = path.read_text()
    return set(re.findall(r"suffix: '([a-z0-9-]+)'", text)) | set(re.findall(r"name: '\$\{rulePrefix\}-([a-z0-9-]+)'", text))


def test_rule_lists_equal_the_template_suffixes_and_never_overlap():
    assert set(RULES["core"]) == suffixes(AZURE / "notify" / "notify.bicep")
    assert set(RULES["github"]) == suffixes(AZURE / "github" / "alerts.bicep")
    assert set(RULES["estate"]) | set(RULES.get("estate_on_request", [])) == suffixes(AZURE / "estate" / "alerts.bicep")
    assert set(RULES["vpn"]) == suffixes(AZURE / "estate" / "vpn.bicep")
    lists = [set(v) for v in RULES.values()]
    assert sum(len(x) for x in lists) == len(set().union(*lists))


def test_every_template_that_creates_a_taggable_resource_takes_tags():
    untaggable = ("dashboardDefinitions", "roleAssignments", "federatedIdentityCredentials", "savedSearches",
                  "diagnosticSettings", "workspaces/tables")
    for f in AZURE.rglob("*.bicep"):
        text = f.read_text()
        created = [m for m in re.findall(r"^\s*resource \w+ '([^@']+)@[^']+'(?! existing)", text, re.M)
                   if not any(u in m for u in untaggable)]
        created = [c for c in created if not re.search(rf"'{re.escape(c)}@[^']+' existing", text)]
        if created and "example" not in f.name:
            assert re.search(r"^param tags object", text, re.M), (f, created)


def test_no_tags_api_and_no_tag_update_anywhere():
    code = "\n".join(l for l in T.S.setup_text().splitlines() if not l.lstrip().startswith("#"))
    assert "az tag " not in code and "tag update" not in code and "--set tags" not in code


# ------------------------------------------------------------------------------------------- status

def status_group(tmp_path, **kw):
    st = T.install_state(untagged=[T.res("st-old", "Microsoft.Storage/storageAccounts", None),
                                   T.res("app-team", "Microsoft.Web/sites", None, install="")], **kw)
    st["me_roles"] = [["Owner", f"/subscriptions/{T.S.SUB}"]]
    return T.Group(tmp_path, st, repo_vars=T.install_vars(T.S.REPO))


def test_status_shows_progress_parts_links_and_the_reader_and_writes_nothing(tmp_path):
    g = status_group(tmp_path)
    p, calls = g.run(["status"], yes=False)
    assert p.returncode == 0, p.stdout + p.stderr
    assert T.writes(calls) == []
    out = p.stdout
    assert re.search(r"core\s+core\s+installed", out) and re.search(r"estate-vpn\s+estate\s+not installed \(optional\)", out)
    assert "Progress: every step of 'all' is installed" in out
    assert "core (the harness's):    12" in out and "github (the harness's):  20" in out
    assert "not the harness's (no harness tag, never touched): 1" in out
    assert "not supported, install 3.4.0 fresh; teardown keeps them): st-old" in out
    assert "repo:o/app:environment:harness-main" in out
    for d in ("security-harness-action-needed", "security-harness-health", "security-harness-prs-actions", "security-harness-azure-entra"):
        assert f"/providers/Microsoft.Dashboard/dashboards/{d}" in out
    assert "object id reader-principal" in out and "/providers/Microsoft.aadiam" in out


def test_status_names_the_next_step_to_run(tmp_path):
    st = T.install_state(estate=False, reader=False)
    st["records"] = {"harness-core": st["records"]["harness-core"]}
    g = T.Group(tmp_path, st, cfg_over={"ACTIVITY_LOG_IN_WORKSPACE": None})
    p, calls = g.run(["status"], yes=False)
    assert p.returncode == 0, p.stdout + p.stderr
    assert "Next: harness/azure/setup.sh notify" in p.stdout and T.writes(calls) == []
    assert "Azure and Entra is not installed" in p.stdout and "not installed (optional: harness/azure/setup.sh core-reader)" in p.stdout


def test_status_without_an_answers_file_says_where_to_start(tmp_path):
    g = status_group(tmp_path)
    g.cfg.unlink()
    p, calls = g.run(["status"], yes=False)
    assert p.returncode == 0, p.stdout + p.stderr
    assert "nothing is set up from this checkout yet" in p.stdout and T.writes(calls) == []


def test_status_snapshot_is_private_and_holds_no_contact(tmp_path):
    g = status_group(tmp_path)
    f = tmp_path / "snap.json"
    p, calls = g.run(["status", "--snapshot", str(f)], yes=False)
    assert p.returncode == 0, p.stdout + p.stderr
    assert T.writes(calls) == [] and stat.S_IMODE(f.stat().st_mode) == 0o600
    text = f.read_text()
    assert T.S.MAIL not in text and T.S.SMS not in text and "value-dcrEndpoint" not in text
    snap = json.loads(text)
    assert {"id-harness-github", "id-harness-estate-reader"} <= set(snap["identities"])
    assert snap["variables"]["o/app HARNESS_AZURE_CLIENT_ID"] != "unset"


# ------------------------------------------------------------------------------------------- doctor

def test_doctor_reads_the_rights_and_writes_nothing(tmp_path):
    g = status_group(tmp_path)
    p, calls = g.run(["doctor"], yes=False)
    assert p.returncode == 0, p.stdout + p.stderr
    assert T.writes(calls) == []
    assert re.search(r"core-reader\s+OK", p.stdout) and "doctor: no problem found" in p.stdout
    # informational GitHub lines (3.4.0): where the full gate runs, push protection, the hook; never a problem
    assert "HARNESS_GATE_BRANCHES   not set: the full gate runs on pull requests into the default branch only" in p.stdout
    assert "secret scanning push protection" in p.stdout and "pre-commit hook" in p.stdout and "core.hooksPath" in p.stdout
    st = g.state
    st["me_roles"] = [["Contributor", f"/subscriptions/{T.S.SUB}/resourceGroups/rg-harness"]]
    g.save(st)
    p, _ = g.run(["doctor"], yes=False)
    assert re.search(r"core-reader\s+MISSING", p.stdout) and re.search(r"github-alerts\s+OK", p.stdout)


# ------------------------------------------------------------------------------------------- access

def test_access_check_lists_every_role_setup_added(tmp_path):
    g = status_group(tmp_path)
    p, calls = g.run(["access", "check"], yes=False)
    assert p.returncode == 0, p.stdout + p.stderr
    assert T.writes(calls) == []
    out = p.stdout
    assert re.search(r"id-harness-github\s+Monitoring Metrics Publisher\s+OK", out)
    assert re.search(r"logic-harness-escalation\s+Monitoring Reader\s+OK", out)
    assert re.search(r"id-harness-estate-reader\s+Log Analytics Reader\s+OK", out)
    assert re.search(r"id-harness-estate-reader\s+Reader\s+WARN", out) and "/providers/Microsoft.aadiam" in out
    assert "access snapshot before setup" in out


def test_access_snapshot_then_check_reports_the_added_role_with_its_removal(tmp_path):
    g = status_group(tmp_path)
    p, calls = g.run(["access", "snapshot"], yes=False)
    assert p.returncode == 0, p.stdout + p.stderr
    snaps = list(tmp_path.glob("access-*.json"))
    assert len(snaps) == 1 and stat.S_IMODE(snaps[0].stat().st_mode) == 0o600 and T.writes(calls) == []
    st = g.state
    scope = f"/subscriptions/{T.S.SUB}/resourceGroups/rg-harness"
    st["me_roles"].append(["Contributor", scope])
    g.save(st)
    p, calls = g.run(["access", "check"], yes=False)
    assert p.returncode == 0, p.stdout + p.stderr
    assert re.search(rf"ADDED\s+Contributor\s+{re.escape(scope)}", p.stdout)
    assert f'az role assignment delete --assignee me-object-id --role "Contributor" --scope "{scope}"' in p.stdout
    assert T.writes(calls) == []


def test_snapshot_compare_reports_tags_and_new_resources_and_fails_on_a_changed_id():
    snap = AZURE / "lib" / "snapshot.py"
    base = {"resources": {"/x/dcr": {"name": "dcr-harness-results", "type": "dcr", "createdAt": "2026-01-01", "tags": {}}},
            "dcr": {"id": "/x/dcr", "immutableId": "dcr-1", "endpoint": "https://e"},
            "identities": {"id-harness-github": {"id": "/x/id", "clientId": "c1", "principalId": "p1", "credentials": ["s"]}},
            "actionGroups": {}, "rules": {}, "exports": {"subscription": [], "entra": []}, "variables": {"o/app HARNESS_AZURE_CLIENT_ID": "h1"}}

    def cmp(tmp, b):
        (tmp / "a.json").write_text(json.dumps(base))
        (tmp / "b.json").write_text(json.dumps(b))
        return subprocess.run([sys.executable, "-I", str(snap), "compare", str(tmp / "a.json"), str(tmp / "b.json")],
                              capture_output=True, text=True)
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        same = json.loads(json.dumps(base))
        same["resources"]["/x/dcr"]["tags"] = {"harness-part": "core"}
        same["resources"]["/x/h"] = {"name": "security-harness-health", "type": "dashboard", "createdAt": "2026-12-21", "tags": {}}
        p = cmp(tmp, same)
        assert p.returncode == 0 and "NEW" in p.stdout and "TAGS" in p.stdout
        for key, sub, val in (("dcr", "immutableId", "dcr-2"), ("variables", "o/app HARNESS_AZURE_CLIENT_ID", "h2")):
            bad = json.loads(json.dumps(base))
            bad[key][sub] = val
            assert cmp(tmp, bad).returncode == 1
        bad = json.loads(json.dumps(base))
        bad["resources"]["/x/dcr"]["createdAt"] = "2026-12-21"
        p = cmp(tmp, bad)
        assert p.returncode == 1 and "RECREATED" in p.stdout


def test_doctor_shows_the_gate_branches_setting(tmp_path):
    st = T.install_state()
    st["me_roles"] = [["Owner", f"/subscriptions/{T.S.SUB}"]]
    g = T.Group(tmp_path, st, repo_vars={**T.install_vars(T.S.REPO), f"{T.S.REPO} HARNESS_GATE_BRANCHES": "main,feature/**"})
    p, calls = g.run(["doctor"], yes=False)
    assert p.returncode == 0, p.stdout + p.stderr
    assert T.writes(calls) == []
    assert "HARNESS_GATE_BRANCHES   main,feature/** (the full gate runs on pull requests into these" in p.stdout
