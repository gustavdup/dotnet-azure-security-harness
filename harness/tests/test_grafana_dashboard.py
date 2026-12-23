"""The Grafana dashboards (harness/azure/dashboards): four generated files current, valid, portable;
every query passes the offline syntax check and uses only columns that
harness/azure/core/results.bicep declares; panel ids unique; header links on each. 3.4.0 (D1): each
dashboard has a proper name, from setup-questions.json; the Identity row moved to "Azure and Entra"."""
import importlib.util
import json
import re
from pathlib import Path

import pytest

AZURE = Path(__file__).resolve().parents[1] / "azure"
GRAFANA = AZURE / "dashboards"
spec = importlib.util.spec_from_file_location("build_dashboard", GRAFANA / "build_dashboard.py")
B = importlib.util.module_from_spec(spec)
spec.loader.exec_module(B)
_dspec = importlib.util.spec_from_file_location("dashboard_definition", AZURE / "lib" / "dashboard_definition.py")
DD = importlib.util.module_from_spec(_dspec)
_dspec.loader.exec_module(DD)
NAMES = {k: f"security-harness-{k}" for k in DD.KEYS}
DEF_ARGS = {"tenant": "tenant-x", "subscription": "sub-x",
            "resource_group": "group-x", "workspace": "log-x1", "names": NAMES}

FILES = {k: GRAFANA / d["file"] for k, d in B.DASHBOARDS.items()}
DASHES = {k: json.loads(f.read_text(encoding="utf-8")) for k, f in FILES.items()}
ACTION, HEALTH, ACTIVITY, AZ_ENTRA = DASHES["action-needed"], DASHES["health"], DASHES["prs-actions"], DASHES["azure-entra"]
GITHUB = ("action-needed", "health", "prs-actions")   # the three GitHub dashboards (github/dashboards.bicep)


def schema_columns() -> set[str]:
    bicep = (AZURE / "core" / "results.bicep").read_text(encoding="utf-8")
    block = bicep[bicep.index("var columns = ["):bicep.index("resource workspace")]
    return set(re.findall(r"name: '(\w+)'", block))


def all_panels(panels):
    for p in panels:
        yield p
        yield from all_panels(p.get("panels", []))


def panels_of(dash):
    return list(all_panels(dash["panels"]))


def by_title(dash, title):
    return next(p for p in panels_of(dash) if p["title"] == title)


def la_queries(dash):
    for v in dash["templating"]["list"]:
        q = v.get("query")
        if isinstance(q, dict) and "azureLogAnalytics" in q:
            yield f"variable {v['name']}", q["azureLogAnalytics"]["query"]
    for p in all_panels(dash["panels"]):
        for t in p.get("targets", []):
            if "azureLogAnalytics" in t:
                yield p["title"], t["azureLogAnalytics"]["query"]


# Words in a query that are not column references: KQL operators and keywords, macros, the result
# column names the queries make (aliases, collected per query below) and table names.
KQL_WORDS = set("""
where summarize by extend project order asc desc join kind leftouter inner on and or not in has startswith
between take distinct count true false null real datetime let typeof string int bool dynamic matches regex top
lookup union print leftanti getschema ColumnName
HarnessResults_CL PrimaryResult CheckNames check_title check_internal
""".split())


def column_refs(kql: str) -> set[str]:
    # Word tables (CheckNames, ReasonWords, KindWords): their names and columns are the query's own, not the table's.
    own = set(re.findall(r"let (\w+) = datatable\(", kql))
    for decl in re.findall(r"let \w+ = datatable\(([^)]*)\)", kql):
        own |= set(re.findall(r"(\w+)\s*:\s*\w+", decl))
    q = re.sub(r"let \w+ = datatable\(.*?\];", "", kql, flags=re.S)
    q = re.sub(r'@?"(?:[^"\\]|\\.)*"', '""', q)          # string literals
    q = re.sub(r"'(?:[^'\\]|\\.)*'", "''", q)
    q = re.sub(r'\[""\]', "", q)                           # ["Display name"] (now empty)
    q = re.sub(r"\$__\w+|\$\w+", "", q)                     # Grafana macros and variables
    aliases = set(re.findall(r"\b(\w+)\s*=(?!=|~)", q))      # X = ... (not == or =~)
    refs = set()
    for m in re.finditer(r"(?<![\w.])([A-Za-z_]\w*)\b(?!\s*\()", q):
        w = m.group(1)
        if w in KQL_WORDS or w in aliases or w in own:
            continue
        refs.add(w)
    return refs


def test_generated_files_are_current():
    for k, dash in B.build_all().items():
        assert dash == DASHES[k], f"{k}: run python3 harness/azure/dashboards/build_dashboard.py"
    assert not (GRAFANA / "dashboard.json").exists(), "the single dashboard.json of 3.3.0 and earlier is replaced"


def test_the_json_files_are_exactly_the_four_generated_ones():
    """No file of an old name (dashboard-action.json, dashboard-activity.json) is left behind."""
    assert sorted(f.name for f in GRAFANA.glob("*.json")) == sorted(
        ["action-needed.json", "health.json", "prs-actions.json", "azure-entra.json"])


def test_four_dashboards_have_proper_names_and_uids():
    """D1: the displayed title says what the dashboard shows (no generic prefix); uid = the default
    resource name <DASHBOARD_NAME>-<key>."""
    assert {k: (d["uid"], d["title"]) for k, d in DASHES.items()} == {
        "action-needed": ("security-harness-action-needed", "Action needed"),
        "health": ("security-harness-health", "Harness health"),
        "prs-actions": ("security-harness-prs-actions", "Pull requests and Actions"),
        "azure-entra": ("security-harness-azure-entra", "Azure and Entra")}
    for d in DASHES.values():
        assert len(d["uid"]) <= 30 and "Security harness" not in d["title"]
        assert d["tags"] == ["security-harness"]
    assert B.UID == "security-harness-action-needed"


def test_dashboards_are_the_ones_setup_questions_defines():
    """One definition (D13): keys, titles, files, parts and steps come from setup-questions.json."""
    doc = json.loads((AZURE / "setup-questions.json").read_text(encoding="utf-8"))["dashboards"]
    assert [d["key"] for d in doc] == list(B.DASHBOARDS)
    for d in doc:
        mine = B.DASHBOARDS[d["key"]]
        assert mine["title"] == d["title"] and f"harness/azure/dashboards/{mine['file']}" == d["file"]
        assert mine["uid"] == f"security-harness-{d['suffix']}" and mine["part"] == d["part"] and mine["step"] == d["step"]
        assert FILES[d["key"]].is_file()
    assert {k for k, d in B.DASHBOARDS.items() if d["part"] == "github"} == set(GITHUB)
    assert B.DASHBOARDS["azure-entra"]["part"] == "estate"


def test_no_link_marker_is_a_prefix_of_another():
    """Bicep replace() matches substrings: a marker that is a prefix of another would corrupt it
    (the 3.3.1 marker #harness-dashboard-action inside #harness-dashboard-action-needed)."""
    markers = [B.link_marker(k) for k in B.DASHBOARDS]
    assert markers == [f"https://portal.azure.com/#harness-dashboard-{k}" for k in
                       ("action-needed", "health", "prs-actions", "azure-entra")]
    for a in markers:
        for b in markers:
            assert a == b or not b.startswith(a), (a, b)
    for f in FILES.values():
        text = f.read_text(encoding="utf-8")
        for old in ("#harness-dashboard-action\"", "#harness-dashboard-action)", "#harness-dashboard-activity",
                    "#harness-dashboard-estate"):
            assert old not in text, (f.name, old)


def test_fits_bicep_load_json_content():
    total = 0
    for f in FILES.values():
        n = len(f.read_text(encoding="utf-8"))
        assert n < 1_000_000, f
        total += n
    assert total < 3_000_000  # the ARM template limit is 4 MB


@pytest.mark.parametrize("key", list(B.DASHBOARDS))
def test_panel_ids_are_unique(key):
    ids = [p["id"] for p in panels_of(DASHES[key])]
    assert len(ids) == len(set(ids)) and all(isinstance(i, int) and i > 0 for i in ids)


@pytest.mark.parametrize("key", list(B.DASHBOARDS))
def test_header_links_to_the_other_three(key):
    links = DASHES[key]["links"]
    assert [l["url"] for l in links] == [B.link_marker(k) for k in B.DASHBOARDS if k != key]
    assert [l["title"] for l in links] == [B.DASHBOARDS[k]["title"] for k in B.DASHBOARDS if k != key]
    nav = DASHES[key]["panels"][0]
    assert nav["type"] == "text" and all(B.link_marker(k) in nav["options"]["content"] for k in B.DASHBOARDS if k != key)


def test_github_dashboards_get_their_definitions_with_every_marker_replaced():
    """3.4.0 (G10): Azure refuses a string over 131072 characters made by a template function, and
    Harness health is longer, so lib/dashboard_definition.py replaces the markers and
    github/dashboards.bicep passes each definition straight to serializedData."""
    bicep = (AZURE / "github" / "dashboards.bicep").read_text(encoding="utf-8")
    for k in GITHUB:
        p = {"action-needed": "actionNeededJson", "health": "healthJson", "prs-actions": "prsActionsJson"}[k]
        assert f"param {p} string" in bicep and f"serializedData: {p}\n" in bicep, k
    code = "\n".join(line.split("//", 1)[0] for line in bicep.splitlines())
    for fn in ("loadJsonContent(", "loadTextContent(", "replace(", "string("):
        assert fn not in code, fn
    assert DD.KEYS == tuple(B.DASHBOARDS) and all(DD.link_marker(k) == B.link_marker(k) for k in B.DASHBOARDS)
    assert (DD.DAILY_WATCH_MARKER, DD.ESTATE_REPO_MARKER) == ("'harness-daily-watch-repos'", B.ESTATE_REPO_MARKER)
    for k in GITHUB:
        out = DD.definition(DASHES[k], daily_watch=["Owner/Daily"], estate_repo="Owner/Harness", **DEF_ARGS)
        for marker in (B.DEFAULT_TENANT, B.DEFAULT_SUBSCRIPTION, B.DEFAULT_WORKSPACE, "#harness-dashboard-",
                       "harness-daily-watch-repos", "harness-estate-repo"):
            assert marker not in out, (k, marker)
        assert json.loads(out)["title"] == DASHES[k]["title"]
        for other in B.DASHBOARDS:
            if other != k:
                assert (f"https://portal.azure.com/#@{DEF_ARGS['tenant']}/resource/subscriptions/{DEF_ARGS['subscription']}"
                        f"/resourceGroups/group-x/providers/Microsoft.Dashboard/dashboards/security-harness-{other}") in out, (k, other)
    health = DD.definition(DASHES["health"], daily_watch=["Owner/Daily", "o/b"], estate_repo="Owner/Harness", **DEF_ARGS)
    assert health.count("dynamic(['Owner/Daily','o/b'])") == 3 and "'owner/harness'" in health
    assert ("/subscriptions/sub-x/resourceGroups/group-x/providers/"
            "Microsoft.OperationalInsights/workspaces/log-x1") in health
    empty = DD.definition(DASHES["health"], **DEF_ARGS)
    assert "dynamic([])" in empty and "'harness-" not in empty


def test_dashboard_definition_refuses_a_quote_in_a_repo_and_a_missing_name():
    with pytest.raises(ValueError):
        DD.definition(DASHES["health"], daily_watch=["o/a'"], **DEF_ARGS)
    with pytest.raises(ValueError):
        DD.definition(DASHES["health"], **{**DEF_ARGS, "names": {"health": "x"}})


def test_dashboard_definition_cli_writes_a_private_file(tmp_path):
    import subprocess
    import sys
    out = tmp_path / "health.json"
    args = [sys.executable, "-I", str(AZURE / "lib" / "dashboard_definition.py"), str(out), str(FILES["health"]),
            "--tenant", DEF_ARGS["tenant"], "--subscription", DEF_ARGS["subscription"], "--resource-group", "group-x",
            "--workspace", "log-x1", "--daily-watch", "o/a,o/b", "--estate-repo", "o/h"]
    args += [x for k in DD.KEYS for x in ("--name", f"{k}={NAMES[k]}")]
    p = subprocess.run(args, capture_output=True, text=True)
    assert p.returncode == 0, p.stderr
    assert (out.stat().st_mode & 0o777) == 0o600
    assert out.read_text() == DD.definition(json.loads(FILES["health"].read_text()), daily_watch=["o/a", "o/b"],
                                            estate_repo="o/h", **DEF_ARGS)


def test_azure_entra_stays_under_the_template_string_limit():
    """estate/dashboard.bicep still replaces its markers with replace(): the result must stay under
    the 131072 characters Azure allows a template function, with room for the replacements (a
    workspace id and portal URLs of up to 250 characters) and 5000 characters to spare."""
    compact = json.dumps(DASHES["azure-entra"], separators=(",", ":"), ensure_ascii=False)
    markers = sum(compact.count(m) for m in (B.DEFAULT_TENANT, B.DEFAULT_SUBSCRIPTION, B.DEFAULT_WORKSPACE,
                                              *map(B.link_marker, B.DASHBOARDS)))
    assert len(compact) + 250 * markers + 5000 < DD.ARM_STRING_LIMIT, (len(compact), markers)


def test_estate_dashboard_bicep_loads_azure_entra_and_replaces_the_markers():
    """G3 (estate/dashboard.bicep): loads azure-entra.json and replaces the tenant, subscription and
    workspace markers and the four link markers."""
    bicep = (AZURE / "estate" / "dashboard.bicep").read_text(encoding="utf-8")
    assert "loadJsonContent('../dashboards/azure-entra.json')" in bicep
    for marker in (B.DEFAULT_TENANT, B.DEFAULT_SUBSCRIPTION, B.DEFAULT_WORKSPACE, *map(B.link_marker, B.DASHBOARDS)):
        assert f"'{marker}'" in bicep, marker


def test_every_query_passes_the_offline_syntax_check():
    out = list(B.queries())
    assert len(out) >= 50
    assert {k for k, *_ in out} == set(B.DASHBOARDS)
    bad = {(k, t): B.lint(q) for k, t, _, q in out if B.lint(q)}
    assert not bad, bad


def test_lint_catches_broken_queries():
    assert B.lint('T | where x == "a"') == []
    assert B.lint('T | where strcat("a", repo') != []          # the GH helper used wrongly
    assert B.lint('T | where x == "a') != []                    # string not closed
    assert B.lint("T | wher x == 1") != []                     # unknown operator
    assert B.lint("let a = T | where x == 1\na") != []          # let without ;
    assert B.lint("T | where $__timeFilter(TimeGenerated)") != []


def test_harness_queries_use_declared_columns():
    cols = schema_columns()
    assert {"alert_title", "latest_version"} <= cols and not {"title", "latest"} & cols
    bad = {}
    for key, dash in DASHES.items():
        for title, kql in la_queries(dash):
            if "HarnessResults_CL" not in kql:
                continue
            missing = column_refs(kql) - cols - {"TimeGenerated"}
            if missing:
                bad[(key, title)] = sorted(missing)
    assert not bad, f"columns not in main.bicep: {bad}"


def test_column_check_catches_reserved_names():
    assert "title" in column_refs('HarnessResults_CL | project Alert = title')
    assert "alert_title" in column_refs('HarnessResults_CL | project Alert = alert_title')
    assert "latest" not in column_refs('HarnessResults_CL | where x == "latest"')
    assert "check_title" not in column_refs(B.CHECK_NAMES + "\nHarnessResults_CL\n" + B.NAMED)


def test_checks_show_plain_titles_with_the_id_beside_them():
    assert B.NAMES["PR-04"] == ("Secrets in code", False)
    assert B.NAMES["HX-POLICY"] == ("Harness settings valid", False)
    assert B.NAMES["HX-RESULTS"] == ("Result files readable and unchanged", False)
    for internal in ("HX-SELFTEST", "HX-VERSIONS", "AW-HEARTBEAT"):
        assert B.NAMES[internal][1] is True, internal
    assert '"PR-04", "Secrets in code", false' in B.CHECK_NAMES
    q = by_title(HEALTH, "Latest status per check")["targets"][0]["azureLogAnalytics"]["query"]
    assert "Check = CheckName, Id = check_id" in q


def test_internal_checks_are_on_health_not_action_needed():
    a = by_title(ACTION, "Open alerts (pages first)")["targets"][0]["azureLogAnalytics"]["query"]
    h = by_title(HEALTH, "Harness alerts (the harness's own checks)")["targets"][0]["azureLogAnalytics"]["query"]
    assert "| where Internal == false" in a and "| where Internal == true" in h


@pytest.mark.parametrize("name", ["ds", "sub", "workspace", "repository", "workflow", "status", "state"])
def test_variables_present(name):
    assert any(name in {v["name"] for v in d["templating"]["list"]} for d in DASHES.values())


def test_variables_are_only_those_a_dashboard_uses():
    assert "state" not in {v["name"] for v in ACTIVITY["templating"]["list"]}
    for k in GITHUB:
        names = {v["name"] for v in DASHES[k]["templating"]["list"]}
        assert {"ds", "sub", "workspace", "repository"} <= names
    # Azure and Entra reads the workspace and Azure Resource Graph, not one repo's rows
    assert [v["name"] for v in AZ_ENTRA["templating"]["list"]] == ["ds", "sub", "workspace"]


def test_state_defaults_to_open_and_time_range_is_set():
    state = next(v for v in ACTION["templating"]["list"] if v["name"] == "state")
    assert state["current"]["value"] == "Open"
    for d in DASHES.values():
        assert d["time"]["from"].startswith("now-")


def test_no_hard_coded_workspace_or_subscription():
    lib = (AZURE / "lib" / "dashboard_definition.py").read_text(encoding="utf-8")
    assert B.DEFAULT_SUBSCRIPTION in lib and B.DEFAULT_WORKSPACE in lib
    for f in FILES.values():
        text = f.read_text(encoding="utf-8")
        assert not re.search(r"/subscriptions/[0-9a-f]{8}", text, re.I)
        assert not re.search(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", text, re.I)
        assert B.DEFAULT_SUBSCRIPTION in text and B.DEFAULT_WORKSPACE in text


def test_every_query_goes_through_the_variables():
    for d in DASHES.values():
        for p in all_panels(d["panels"]):
            for t in p.get("targets", []):
                assert t["datasource"] == {"type": "grafana-azure-monitor-datasource", "uid": "${ds}"}
                if "azureLogAnalytics" in t:
                    assert t["azureLogAnalytics"]["resources"] == ["$workspace"]
                else:
                    assert t["subscriptions"] == ["$sub"]


def test_layout_glossary_nav_tiles_then_panels_then_rows():
    for key, d in DASHES.items():
        top = d["panels"]
        glossary = top[-1]
        assert glossary["type"] == "row" and glossary["collapsed"] is True and glossary["panels"][0]["type"] == "text"
        for word in ("PASS", "ERROR", "WARN", "NOT_CONFIGURED", "Acknowledged", "Sev0", "KEV", "GHSA", "EST-", "HX-"):
            assert word in glossary["panels"][0]["options"]["content"], word
        first_row = next(i for i, p in enumerate(top) if p["type"] == "row")
        stats = [p for p in top[:first_row] if p["type"] == "stat" and p["title"] != "Missing columns"]
        assert len(stats) == (4 if key == "azure-entra" else 6) and len({p["gridPos"]["y"] for p in stats}) == 1, key
    assert [p["title"] for p in ACTION["panels"] if p["type"] == "row"] == [
        "Advisories", "Azure and Entra", "What the words mean"]
    assert [p["title"] for p in HEALTH["panels"] if p["type"] == "row"] == ["Versions and updates", "Issues",
                                                                         "Self-improvement", "What the words mean"]
    assert [p["title"] for p in ACTIVITY["panels"] if p["type"] == "row"] == ["What the words mean"]
    assert [p["title"] for p in AZ_ENTRA["panels"] if p["type"] == "row"] == [
        "Azure alerts", "Entra and control plane", "Log exports", "VPN sign-ins", "What the words mean"]


def test_no_plain_panel_follows_a_collapsed_row_without_another_row_between():
    # The portal gives every non-row panel after a row to that row, so a folded row must not be followed by panels.
    for key, d in DASHES.items():
        after_collapsed = False
        for p in d["panels"]:
            if p["type"] == "row":
                after_collapsed = p["collapsed"]
            else:
                assert not after_collapsed, f"{key}: {p['title']!r} would be swallowed by a collapsed row"
        assert d["panels"][-1]["type"] == "row" and d["panels"][-1]["collapsed"] is True, key
        assert d["panels"][0]["type"] != "row", key


def test_titles_fit_their_panels_tables_are_tall_enough_and_the_grid_has_no_overlaps():
    for key, d in DASHES.items():
        plain = [p for p in d["panels"] if p["type"] != "row"]
        cells = set()
        for p in plain:
            g = p["gridPos"]
            assert len(p["title"]) <= int(4.5 * g["w"]), f"{key}: {p['title']!r} is too long for {g['w']} columns"
            if p["type"] == "table":
                assert g["h"] >= B.MIN_TABLE_H - 2, f"{key}: {p['title']!r} is too short to show its rows"
            if p["type"] == "stat":
                assert g["h"] >= 4
            for x in range(g["x"], g["x"] + g["w"]):
                for y in range(g["y"], g["y"] + g["h"]):
                    assert (x, y) not in cells, f"{key}: {p['title']!r} overlaps another panel"
                    cells.add((x, y))
        # panels sharing a grid row are equally tall
        rows = {}
        for p in plain:
            rows.setdefault(p["gridPos"]["y"], set()).add(p["gridPos"]["h"])
        assert all(len(h) == 1 for h in rows.values()), key


def test_roadmap_panels_are_where_the_roadmap_puts_them():
    titles = {k: {p["title"] for p in panels_of(d)} for k, d in DASHES.items()}
    assert {"Open page alerts", "Main blocked", "Overdue alerts", "Open critical and high Dependabot alerts",
            "Failed Dependabot security updates",
            "Dependabot security pull requests waiting for approval", "Suppressions expiring in 14 days"} <= titles["action-needed"]
    assert {"Heartbeat: latest run and last success per workflow and repo", "Checks in ERROR (latest run)",
            "Delivery failures (7 days)", "Harness version per repo", "Update jobs (Dependabot must run every week)",
            "Reader tokens (expiry)", "Settings drift (GH-BASELINE)",
            "Gates in warn mode (each flips to blocking on its date)",
            "Nightly collectors (rows for the dashboards)"} <= titles["health"]
    assert {"Pull request gate outcomes per day", "Checks that block most (pull requests)",
            "Warnings per check over time (pull requests)", "Run durations and estimated minutes per workflow",
            "Minutes by gate mode (pull requests)", "Dependabot pull requests opened and merged",
            "Gate minutes (30d)"} <= titles["prs-actions"]
    assert {"Azure alerts per rule (30 days)", "Entra changes on the alert list (AuditLogs)",
            "Control-plane changes (AzureActivity)", "Escalation steps (escalation Logic App)",
            "Log export check (EST-08)", "Log tables: newest row", "W-4c: Activity Log export watch",
            "VPN sign-ins per day by result", "VPN sign-ins by country", "Top failing VPN users",
            "Top failing VPN addresses", "Firewall administrator logins", "VPN log source: newest row"} <= titles["azure-entra"]


def test_snapshot_panels_read_the_newest_complete_collection():
    """Dependabot alerts: the newest nightly whose EST-07 ran (not ERROR). Pull requests: the newest
    collector run whose marker says PASS. Runs: one row per run and attempt (the window overlaps)."""
    assert 'check_id == "EST-07" and outcome != "ERROR"' in B.VULNS
    assert 'source == "security_pr" and outcome == "PASS"' in B.PRS
    assert "by repo, run_id, attempt" in B.RUNS and "by repo, run_id, attempt" in B.PR_RUNS
    assert "by repo, run_id, attempt, check_id" in B.PR_CHECKS


def test_missing_archive_is_error_never_pass():
    # anything not PASS, FAIL, DRAFT or OTHER_BASE (MISSING, UNKNOWN) is ERROR
    assert '"OTHER_BASE", "OTHER BASE", "ERROR")' in B.PR_RUNS
    assert 'overall == "PASS" and warnings > 0, "PASS with warnings"' in B.PR_RUNS


def test_every_column_link_is_a_real_data_link_opening_a_new_tab():
    """No data source link (Logs query blade) survives; each data link points at a link_* column the query makes."""
    n = 0
    for d in DASHES.values():
        for p in all_panels(d["panels"]):
            fc = p.get("fieldConfig")
            if not fc:
                continue
            overrides = fc["overrides"]
            assert overrides[0] == {"matcher": {"id": "byRegexp", "options": "/.*/"},
                                    "properties": [{"id": "links", "value": []}]}, p["title"]
            q = json.dumps(p["targets"])
            for o in overrides[1:]:
                for prop in o["properties"]:
                    if prop["id"] == "links":
                        for link in prop["value"]:
                            n += 1
                            assert link["targetBlank"] is True
                            field = re.fullmatch(r"\$\{__data\.fields\.(link_\w+)\}", link["url"]).group(1)
                            assert field in q, (p["title"], field)
            for link in p.get("links", []):
                assert link["targetBlank"] is True and link["url"].startswith("https://")
    assert n >= 60


def test_multi_value_variables_send_all_for_contains():
    n = 0
    for d in DASHES.values():
        for v in d["templating"]["list"]:
            if v.get("multi"):
                n += 1
                assert v["includeAll"] and v["allValue"] == "all", v["name"]
    assert n >= len(DASHES), "no multi-value variable found: the test would pass on nothing"


def test_colours_are_value_mappings_never_green_by_default():
    words = B.STATUS_COLOURS
    assert words["Sev0"] == "red" and words["Sev1"] == "orange" and words["Sev2"] == "yellow"
    assert words["Sev3"] == "blue" and words["New"] == "red" and words["Acknowledged"] == "orange"
    assert words["Closed"] == "green" and words["ERROR"] == "orange" and words["FAIL"] == "red"
    assert words["MISSING"] == "orange" and words["OVERDUE"] == "red"
    for d in DASHES.values():
        for p in all_panels(d["panels"]):
            if p["type"] == "table":
                assert p["fieldConfig"]["defaults"]["color"] == {"mode": "fixed", "fixedColor": "transparent"}, p["title"]


def test_tabs_layout_has_the_same_panels():
    for key in B.DASHBOARDS:
        v1 = DASHES[key]
        v2 = B.build(key, "tabs")
        tabs = [t["spec"]["title"] for t in v2["layout"]["spec"]["tabs"]]
        assert tabs[0] == "Overview" and tabs[-1] == "What the words mean"
        v1_panels = [p for p in all_panels(v1["panels"]) if p["type"] != "row"]
        assert len(v2["elements"]) == len(v1_panels)
        assert {v["spec"]["name"] for v in v2["variables"]} == {v["name"] for v in v1["templating"]["list"]}
        assert v2["links"] == v1["links"]


def test_tables_sort_newest_first_page_and_colour_statuses():
    tables = [p for d in DASHES.values() for p in all_panels(d["panels"]) if p["type"] == "table"]
    assert tables
    for p in tables:
        assert p["options"]["footer"]["enablePagination"] is True
        words = p["fieldConfig"]["defaults"]["mappings"][0]["options"]
        assert {"PASS", "FAIL", "ERROR", "WARN", "NOT_CONFIGURED"} <= set(words)
    assert by_title(ACTION, "Pages sent (alerts that paged the on-duty person)")["options"]["sortBy"] == [
        {"displayName": "Time", "desc": True}]


def test_outcome_chart_series_have_fixed_colours_and_error_label():
    p = by_title(ACTIVITY, "Check results over time (main branch and nightly)")
    assert p["fieldConfig"]["defaults"]["displayName"] == "${__field.labels.outcome}"
    colours = {o["matcher"]["options"]: o["properties"][0]["value"]["fixedColor"]
               for o in p["fieldConfig"]["overrides"][1:]}
    assert colours == {"PASS": "green", "FAIL": "red", "BLOCK": "red", "ERROR": "orange", "BASELINE": "blue", "WARN": "yellow",
                       "NOT_CONFIGURED": "text"}
    q = p["targets"][0]["azureLogAnalytics"]["query"]
    assert "iff(outcome" not in q   # no mapping: the stored word is shown
    g = by_title(ACTIVITY, "Pull request gate outcomes per day")
    colours = {o["matcher"]["options"]: o["properties"][0]["value"]["fixedColor"] for o in g["fieldConfig"]["overrides"][1:]}
    assert colours == dict(B.GATE_SERIES)


def test_error_is_stored_and_shown_as_error():
    assert "text" not in B.STATUS_MAPPINGS[0]["options"]["ERROR"]
    status = next(v for v in HEALTH["templating"]["list"] if v["name"] == "status")
    assert {"text": "ERROR", "value": "ERROR", "selected": False} in status["options"]
    assert "| **ERROR** |" in B.GLOSSARY and "stored as" not in B.GLOSSARY


def test_heartbeat_takes_result_from_the_latest_run_per_repo():
    q = by_title(HEALTH, "Heartbeat: latest run and last success per workflow and repo")["targets"][0]["azureLogAnalytics"]["query"]
    assert "by repo, workflow, run_id" in q and "arg_max(TimeGenerated, run_id, Overall" in q
    assert 'LastSuccess = maxif(TimeGenerated, Overall == "PASS")' in q


# setup.sh: deploying, naming and tearing down the dashboards is tested with the steps that do it
# (github-dashboards and estate-dashboard: test_340_steps.py, test_340_estate.py; teardown:
# test_340_teardown.py). The 3.3.1 tests of --only dashboard went with that flag.


# ---------------------------------------------------------------------------------------------- GH-ACCESS (lane 5 rows)

ACCESS_ROWS = json.loads((Path(__file__).parent / "fixtures" / "collect" / "access_entry_rows.json").read_text())


def _hr_columns(kql: str) -> set[str]:
    return column_refs(kql) - {"TimeGenerated"}


def test_access_panels_read_only_columns_the_gh_access_rows_carry():
    """The row shape lane 5's GH-ACCESS sends (fixture): every HarnessResults_CL column the two
    panels read is on those rows or in the envelope (repo, run_id, workflow), and declared."""
    carried = set().union(*(r.keys() for r in ACCESS_ROWS)) | {"run_url", "commit"}
    for dash, title in ((ACTION, "Open access findings (GH-ACCESS)"), (HEALTH, "Access check (GH-ACCESS): latest run")):
        q = by_title(dash, title)["targets"][0]["azureLogAnalytics"]["query"]
        cols = _hr_columns(q)
        assert cols <= schema_columns(), (title, cols - schema_columns())
        used = cols - {"RecordType", "check_id", "outcome", "reason", "mode", "owner", "harness_version", "new_findings",
                       "backlog_findings", "workflow", "repo", "run_id", "run_url", "commit"}
        assert used <= carried, (title, used - carried)
        assert not B.lint(next(x for k, t, _, x in B.queries() if t == title))


def test_open_access_findings_keep_new_and_pending_high_first_from_the_newest_good_run():
    q = by_title(ACTION, "Open access findings (GH-ACCESS)")["targets"][0]["azureLogAnalytics"]["query"]
    assert 'check_id == "GH-ACCESS" and outcome != "ERROR"' in q and 'RecordType == "access_entry"' in q
    assert '| where state in ("New", "Pending")' in q and "| order by Rank asc" in q
    keep = [r for r in ACCESS_ROWS if r["RecordType"] == "access_entry" and r["state"] in ("New", "Pending")]
    assert [r["dedup_key"].split(":")[1] for r in keep] == ["collaborator"]
    assert B.STATUS_COLOURS["New"] == "red" and B.STATUS_COLOURS["Pending"] == "orange"


def test_access_entry_rows_cannot_fire_the_overdue_rules():
    """access_entry rows carry dedup_key and state but no due date: overdueBase needs isnotnull(due)."""
    assert all("due" not in r for r in ACCESS_ROWS)


def test_schema_tile_names_every_331_column_and_reads_only_the_table_definition():
    """An install whose table predates 3.3.0 sees why the new panels are empty: the tile counts the
    missing columns through getschema, never by naming a column that may not exist."""
    assert set(B.SCHEMA_330) <= schema_columns()
    q = by_title(HEALTH, "Missing columns")["targets"][0]["azureLogAnalytics"]["query"]
    assert "| getschema" in q and all(f'"{c}"' in q for c in B.SCHEMA_330)
    assert f"Value = {len(B.SCHEMA_330)} - count()" in q


# ---------------------------------------------------------------------------------------------- 3.3.1 (group D)


def _split_top(text: str, sep: str) -> list[str]:
    """Split on sep outside brackets and string literals."""
    parts, depth, quote, cur = [], 0, None, []
    for ch in text:
        if quote:
            cur.append(ch)
            if ch == quote:
                quote = None
            continue
        if ch in "\"'":
            quote = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == sep and depth == 0:
            parts.append("".join(cur))
            cur = []
            continue
        cur.append(ch)
    parts.append("".join(cur))
    return parts


def _names(items: str) -> list[str]:
    out = []
    for item in _split_top(items, ","):
        item = item.strip()
        if not item:
            continue
        m = re.match(r'(\["[^"]+"\]|\w+)\s*=(?!=)', item)
        if m:
            out.append(m.group(1).strip('[]"'))
        else:
            m = re.fullmatch(r'(\["[^"]+"\]|\w+)', item)
            out.append(m.group(1).strip('[]"') if m else None)
    return [n for n in out if n]


def output_columns(kql: str) -> set[str] | None:
    """The columns a query returns, from its last statement: project and summarize start a new set,
    extend adds, project-away removes. None when no operator names the columns (a bare table)."""
    stmt = _split_top(kql.strip().rstrip(";"), ";")[-1]
    cols: set[str] | None = None
    for op in _split_top(stmt, "|")[1:]:
        op = op.strip()
        word = op.split(None, 1)[0] if op else ""
        rest = op[len(word):].strip()
        if word == "project":
            cols = set(_names(rest))
        elif word == "summarize":
            m = re.search(r"\bby\b(?![^(]*\))", rest)
            parts = re.split(r"\sby\s", rest, maxsplit=1) if not m else [rest[:m.start()], rest[m.end():]]
            cols = set(_names(parts[0]) + (_names(parts[1]) if len(parts) > 1 else []))
        elif word == "extend":
            cols = (cols or set()) | set(_names(rest))
        elif word == "project-away":
            cols = (cols or set()) - set(_names(rest))
    return cols


def test_every_linked_column_is_in_the_query_output_columns():
    """3.3.1 item 2: 'Source' stayed linked after the query stopped returning it. Check the output
    columns, not the query text: the visible column and its link_* column must both be returned."""
    checked = 0
    for name, d in DASHES.items():
        for p in all_panels(d["panels"]):
            if p.get("type") not in ("table", "stat") or not p.get("targets"):
                continue
            t = p["targets"][0]
            q = (t.get("azureLogAnalytics") or t.get("azureResourceGraph"))["query"]
            cols = output_columns(q)
            assert cols, (name, p["title"], "output columns not readable")
            for o in p["fieldConfig"]["overrides"][1:]:
                if o["matcher"]["id"] != "byName":
                    continue
                for prop in o["properties"]:
                    if prop["id"] == "links":
                        field = re.fullmatch(r"\$\{__data\.fields\.(link_\w+)\}", prop["value"][0]["url"]).group(1)
                        assert o["matcher"]["options"] in cols, (name, p["title"], o["matcher"]["options"], sorted(cols))
                        assert field in cols, (name, p["title"], field, sorted(cols))
                        checked += 1
    assert checked >= 60


def test_alert_tables_no_longer_link_a_source_column():
    for d in (ACTION, HEALTH):
        p = next(p for p in all_panels(d["panels"]) if p["title"].startswith(("Open alerts", "Harness alerts")))
        linked = {o["matcher"]["options"] for o in p["fieldConfig"]["overrides"] if o["matcher"]["id"] == "byName"}
        assert "Source" not in linked and "Check" in linked


def test_no_link_is_left_to_verify_and_portal_links_carry_tenant_and_subscription():
    src = (GRAFANA / "build_dashboard.py").read_text(encoding="utf-8")
    assert "# VERIFY link" not in src
    assert "#@/resource" not in src
    for const in ("AZURE_RESOURCE", "ALERTS_URL", "ACTIVITY_LOG_URL", "ENTRA_AUDIT_URL", "ALERT_HISTORY_URL"):
        assert getattr(B, const).startswith(f"https://portal.azure.com/#@{B.DEFAULT_TENANT}/"), const
    assert "$sub" in B.ALERTS_URL and "$sub" in B.ACTIVITY_LOG_URL
    out = DD.definition(DASHES["action-needed"], **DEF_ARGS)
    assert B.DEFAULT_TENANT not in out and f"https://portal.azure.com/#@{DEF_ARGS['tenant']}/" in out
    # an alert row links to its own alert (the alert id), a rule row to its rule
    arg = by_title(AZ_ENTRA, "Azure alerts per rule (30 days)")
    q = arg["targets"][0]["azureResourceGraph"]["query"]
    assert f'strcat("{B.AZURE_RESOURCE}", id)' in q
    for d in DASHES.values():
        raw = json.dumps(d)
        assert "#@/" not in raw and "/eventlogs" not in raw


def test_github_dashboard_resource_names_match_the_dashboard_files():
    """G2: the Bicep parameter defaults are the uids (naming-340 section 3)."""
    bicep = (AZURE / "github" / "dashboards.bicep").read_text(encoding="utf-8")
    assert "param actionNeededDashboardName string = 'security-harness-action-needed'" in bicep
    assert "param healthDashboardName string = 'security-harness-health'" in bicep
    assert "param prsActionsDashboardName string = 'security-harness-prs-actions'" in bicep


def test_estate_dashboard_resource_name_matches_the_dashboard_file():
    """G3: the Bicep parameter default is the uid (naming-340 section 3)."""
    estate = (AZURE / "estate" / "dashboard.bicep").read_text(encoding="utf-8")
    assert "param azureEntraDashboardName string = 'security-harness-azure-entra'" in estate


def test_collectors_failing_counts_a_repo_with_check_rows_and_no_collector_marker():
    q = by_title(HEALTH, "Collectors failing")["targets"][0]["azureLogAnalytics"]["query"]
    # every repo with check rows is crossed with both expected sources, then left-joined to the markers
    assert 'print source = "security_pr"' in q and 'print source = "workflow_run"' in q
    assert '| where RecordType == "check"' in q and "join kind=leftouter markers on repo, source" in q
    # no marker (empty outcome), a marker that is not PASS, or an old one: all count
    assert 'isempty(outcome) or outcome != "PASS" or TimeGenerated < ago(26h)' in q
    assert output_columns(q) >= {"Value", "link_value"}


def test_late_workflows_count_a_run_that_only_errors_as_late():
    """AZ-8, dashboard side (owner decision 9): ERROR is not a completed run. The missed-run rule
    (group R) is made to agree."""
    assert B.COMPLETED == '("PASS", "FAIL", "BASELINE")'


def test_panels_that_had_no_designed_link_now_link():
    def linked(d, title):
        p = by_title(d, title)
        return {o["matcher"]["options"] for o in p["fieldConfig"]["overrides"] if o["matcher"]["id"] == "byName"}
    assert {"Severity", "Matches"} <= linked(ACTION, "Matches by severity")
    assert {"Component", "Matches", "Critical", "High", "Advisories"} <= linked(ACTION, "Matches by component (all severities)")
    assert {"Mode", "Runs"} <= linked(ACTIVITY, "Minutes by gate mode (pull requests)")
    assert {"Rule", "Last fired", "State"} <= linked(AZ_ENTRA, "Azure alerts per rule (30 days)")


def test_panel_queries_checks_link_columns_against_the_returned_columns():
    spec = importlib.util.spec_from_file_location("panel_queries", AZURE.parent / "validate" / "live" / "panel_queries.py")
    pq = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(pq)
    need = pq.link_panels(FILES["action-needed"])
    assert need["Matches by component (all severities)"] >= {"Component", "link_advisory"}
    assert "Source" not in need["Open alerts (pages first)"]
    assert pq.plain("where x == '$sub'", 7, "SUB") == "where x == 'SUB'"


# ---------------------------------------------------------------------------------------------- 3.4.0: Azure and Entra (D1)

def _q(panel: dict) -> str:
    t = panel["targets"][0]
    return (t.get("azureLogAnalytics") or t.get("azureResourceGraph"))["query"]


def test_the_identity_row_moved_to_azure_and_entra_and_action_needed_links_there():
    moved = {"Azure alerts per rule (30 days)", "Entra changes on the alert list (AuditLogs)",
             "Control-plane changes (AzureActivity)", "Escalation steps (escalation Logic App)"}
    for k in GITHUB:
        titles = {p["title"] for p in panels_of(DASHES[k])}
        assert not moved & titles and "Azure identity and control-plane alerts (30 days)" not in titles, k
        raw = json.dumps(DASHES[k])
        assert "AuditLogs" not in raw and "HarnessSignin" not in raw, k
        # AzureActivity only in Harness health's two change tables (who changed the harness's resources)
        users = {p["title"] for p in panels_of(DASHES[k]) if "AzureActivity" in json.dumps(p.get("targets", []))}
        assert users == ({"Harness resources: last change", "Recent changes to harness resources (30 d)"}
                         if k == "health" else set()), (k, users)
    assert moved <= {p["title"] for p in panels_of(AZ_ENTRA)}
    row = [p for p in ACTION["panels"] if p["type"] != "row"]
    link = by_title(ACTION, "Azure and Entra dashboard")
    assert link["type"] == "text" and f"({B.link_marker('azure-entra')})" in link["options"]["content"]
    assert "setup.sh estate-dashboard" in link["options"]["content"]
    # Open Azure pages stay visible on Action needed even without the Azure and Entra part.
    tile = by_title(ACTION, "Azure alerts still new")
    assert tile["type"] == "stat" and "azureResourceGraph" in tile["targets"][0] and link in row


def test_azure_alert_panels_read_every_kind_of_harness_rule():
    """W-4c is an Activity Log alert (group V), the escalation alerts are metric alerts: a regex that
    only reads /scheduledqueryrules/ would drop their firings."""
    assert '/(scheduledqueryrules|activitylogalerts|metricalerts)/([^/]+)$", 2, RuleId)' in B.HARNESS_ALERTS
    for title in ("Azure alerts per rule (30 days)", "Azure alerts still new"):
        assert B.alerts_of(B.ESTATE_PARTS) in _q(by_title(AZ_ENTRA, title)), title
        assert by_title(AZ_ENTRA, title)["targets"][0]["subscriptions"] == ["$sub"]
    # Action needed counts every harness rule, whatever its part
    action = _q(by_title(ACTION, "Azure alerts still new"))
    assert B.HARNESS_ALERTS in action and "harness-part" not in action
    assert 'where State == "New"' in _q(by_title(AZ_ENTRA, "Azure alerts still new"))


def test_w4c_panel_shows_the_activity_log_alert_and_says_when_it_is_missing():
    p = by_title(AZ_ENTRA, "W-4c: Activity Log export watch")
    q = _q(p)
    assert q.startswith("resources\n") and '"microsoft.insights/activitylogalerts" and name contains "-w4c-"' in q
    assert 'iff(tobool(properties.enabled), "Enabled", "Disabled")' in q and "diagnosticSettings/" in q
    assert p["fieldConfig"]["defaults"]["noValue"] == "W-4c not set up: run harness/azure/setup.sh estate-alerts"
    assert B.STATUS_COLOURS["Enabled"] == "green" and B.STATUS_COLOURS["Disabled"] == "red"
    assert "w4c-activity-export-changed" in json.loads((AZURE / "setup-questions.json").read_text())["rules"]["estate"]


def test_log_export_panels_read_est08_and_the_log_tables_themselves():
    est = _q(by_title(AZ_ENTRA, "Log export check (EST-08)"))
    assert 'RecordType == "check" and check_id == "EST-08"' in est and f"ago({B.STATE_DAYS}d)" in est
    assert f'print reason = "{B.EST08_NONE}" | where toscalar(r | count) == 0' in est
    tile = _q(by_title(AZ_ENTRA, "Log exports not OK (EST-08)"))
    assert 'countif(outcome !in ("PASS", "BASELINE"))' in tile
    newest = _q(by_title(AZ_ENTRA, "Log tables: newest row"))
    # a table that is not in the workspace (its export never set up) must not fail the panel
    assert "union isfuzzy=true" in newest
    # a fuzzy union with no table that resolves still fails: an empty typed leg always does
    assert f"union isfuzzy=true\n    {B.LOG_EMPTY}," in newest and B.LOG_EMPTY == "(datatable(Last: datetime, Table: string) [])"
    for table, _, hours in B.LOG_TABLES:
        assert f'({table} | where TimeGenerated > ago(30d) | summarize Last = max(TimeGenerated) | extend Table = "{table}")' in newest
    assert {t for t, _, h in B.LOG_TABLES if h == 48} == {"AuditLogs", "AzureActivity"}
    assert B.LOG_NEWEST in _q(by_title(AZ_ENTRA, "Log tables silent"))


VPN_TITLES = ("VPN sign-ins per day by result", "VPN log source: newest row", "VPN sign-ins by country",
              "Top failing VPN users", "Top failing VPN addresses", "Firewall administrator logins", "VPN sign-in failures")


def test_vpn_panels_read_only_the_signin_function_and_its_columns():
    """G8 contract: every VPN panel reads HarnessSignin() (12 columns), never a log table, so
    VPN_LOG_SOURCE can change under them."""
    assert B.VPN_COLUMNS == ("TimeGenerated", "User", "SrcIp", "Country", "Result", "Reason", "Device", "IsAdmin",
                             "Service", "Source", "DeviceTrust", "Ingested")
    fn = AZURE / "estate" / "vpn-function.bicep"
    if fn.exists():   # G8's file, on the branch once G8 merges
        text = fn.read_text(encoding="utf-8")
        assert all(c in text for c in B.VPN_COLUMNS) and "'HarnessSignin'" in text
    words = KQL_WORDS | {"HarnessSignin", "r", "bin", "heartbeat", "success", "failure"}
    for title in VPN_TITLES:
        q = _q(by_title(AZ_ENTRA, title))
        assert "HarnessSignin()" in q, title
        for table in ("SigninLogs", "Syslog", "CommonSecurityLog", "HarnessResults_CL"):
            assert table not in q, (title, table)
        extra = column_refs(q) - set(B.VPN_COLUMNS) - words - {"Value", "link_value", "Rows", "SignIns", "Failures", "Users",
                                                                "Last", "Hours", "Address"}
        assert not extra, (title, extra)
    sign_ins = [t for t in VPN_TITLES if t not in ("VPN log source: newest row", "Firewall administrator logins")]
    for title in sign_ins:
        assert 'Service != "heartbeat"' in _q(by_title(AZ_ENTRA, title)), title
    assert 'Service == "firewall-admin"' in _q(by_title(AZ_ENTRA, "Firewall administrator logins"))


def test_vpn_panels_say_the_kit_is_not_installed_when_the_function_has_no_rows():
    """estate-dashboard deploys HarnessSignin() as a stub with no rows: each VPN table then shows one
    row with the text (in its first column), the chart and the tile a grey text, never a bare 'No data'
    or a green 0. A kit that is installed but has no failures shows an empty table instead."""
    assert B.VPN_NONE.startswith("VPN kit not installed") and "harness/azure/estate/VPN.md" in B.VPN_NONE
    for title in VPN_TITLES:
        p = by_title(AZ_ENTRA, title)
        q = _q(p)
        if p["type"] == "table":
            first = re.search(r"\| union \(print (\w+) = \"([^\"]+)\" \| where (.*) == 0\)", q)
            assert first and first.group(2) == B.VPN_NONE and first.group(3) == B.VPN_ANY, title
            cols = output_columns(q)
            shown = [c for c in cols if not c.startswith("link_")]
            assert first.group(1) in cols or "Address" in cols, (title, shown)
        elif p["type"] == "timeseries":
            assert p["fieldConfig"]["defaults"]["noValue"] == B.VPN_NONE
        else:
            assert p["fieldConfig"]["defaults"]["noValue"] == "no VPN data" and "| where Rows > 0" in q
    assert B.VPN_ANY == "toscalar(HarnessSignin() | where TimeGenerated > ago(30d) | count)"
    assert {"success": "green", "failure": "red", "interrupted": "orange"}.items() <= dict(B.VPN_SERIES).items()


def test_azure_and_entra_is_part_estate_and_reads_no_repo_variable():
    assert B.DASHBOARDS["azure-entra"]["step"] == "estate-dashboard"
    assert "$repository" not in json.dumps(AZ_ENTRA) and "$workflow" not in json.dumps(AZ_ENTRA)
    assert AZ_ENTRA["description"].startswith("Azure and Entra: ")


def test_harness_health_lists_who_last_changed_the_harness_resources_from_the_activity_log():
    """D9 (owner): Resource Graph has no systemData for action groups, metric alerts, Logic Apps, the
    identity or the workspace (G6, live), so both tables read AzureActivity of the harness's resource
    group (the group of the Workspace variable)."""
    last = by_title(HEALTH, "Harness resources: last change")
    recent = by_title(HEALTH, "Recent changes to harness resources (30 d)")
    for p in (last, recent):
        q = p["targets"][0]["azureLogAnalytics"]["query"]
        assert p["targets"][0]["azureLogAnalytics"]["dashboardTime"] is False and "systemData" not in q
        assert q.startswith(B.HARNESS_CHANGES) and B.ACTIVITY_NONE_ROW in q
        assert 'extract(@"(?i)/resourceGroups/([^/]+)", 1, "$workspace")' in q and "tolower(ResourceGroup) == harnessGroup" in q
        # the table may not be in the workspace yet (no Activity Log export): the query still runs
        assert f"union isfuzzy=true {B.ACTIVITY_EMPTY}, (AzureActivity" in q
        assert 'ActivityStatusValue in~ ("Success", "Succeeded")' in q
        assert 'endswith "/write" or OperationNameValue endswith "/delete"' in q
        cols = output_columns(q)
        assert {"Name", "Changed by", "Operation", "Changed at", "link_resource"} <= cols, cols
    assert B.ACTIVITY_NONE == "Activity Log export not set up: run harness/azure/setup.sh estate-logs"
    assert "by Resource" in _q(last) and "| where TimeGenerated > ago(30d)" in _q(recent)
    assert "--overwrite-drift" in last["description"]
    # a tags write that repeats a resource write of the same operation is dropped; a tags write alone stays
    q = B.HARNESS_CHANGES
    assert "join kind=leftanti resourceWrites on Resource, CorrelationId" in q
    assert 'replace_regex(tolower(_ResourceId), @"/providers/microsoft[.]resources/tags/default$", "")' in q
    assert f'union (changes | where OperationNameValue !~ "{B.TAGS_WRITE}"), tagsAlone' in q


def test_harness_owned_alerts_are_on_harness_health_and_estate_alerts_on_azure_and_entra():
    """W-4, the missed-run rules and the paging-health alerts are harness-owned (parts core and github):
    they must be fully visible without the Azure and Entra part. The split is by the rule's tag
    harness-part, read from Resource Graph resources (an alert carries no tag of its own)."""
    assert B.HARNESS_PARTS == ("core", "github") and B.ESTATE_PARTS == ("estate",)
    health = by_title(HEALTH, "Harness Azure alerts (core and GitHub rules, 30 d)")
    q = _q(health)
    assert B.alerts_of(B.HARNESS_PARTS) in q and 'tostring(tags["harness-part"]) in ("core", "github")' in q
    assert "| join kind=inner (resources" in q and "on RuleKey" in q and "RuleKey = tolower(id)" in q
    for t in B.ALERT_RULE_TYPES:
        assert f'"{t}"' in q, t
    for word in ("W-4", "missed runs", "estate jobs", "page not acknowledged"):
        assert word in health["description"], word
    assert health["targets"][0]["subscriptions"] == ["$sub"] and "Part" in output_columns(q)
    estate = _q(by_title(AZ_ENTRA, "Azure alerts per rule (30 days)"))
    assert 'tostring(tags["harness-part"]) in ("estate")' in estate and '"core"' not in estate
    # the rule lists are per part: core and github here, estate, estate_on_request and vpn on Azure and Entra
    rules = json.loads((AZURE / "setup-questions.json").read_text())["rules"]
    assert {"core", "github", "estate", "estate_on_request", "vpn"} == set(rules)
