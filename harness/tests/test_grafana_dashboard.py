"""The Grafana dashboard (harness/azure/grafana): generated file current, valid, portable, and every
HarnessResults_CL query uses only columns that harness/azure/results/main.bicep declares."""
import importlib.util
import json
import re
from pathlib import Path

import pytest

AZURE = Path(__file__).resolve().parents[1] / "azure"
GRAFANA = AZURE / "grafana"
spec = importlib.util.spec_from_file_location("build_dashboard", GRAFANA / "build_dashboard.py")
B = importlib.util.module_from_spec(spec)
spec.loader.exec_module(B)

DASH = json.loads((GRAFANA / "dashboard.json").read_text(encoding="utf-8"))


def schema_columns() -> set[str]:
    bicep = (AZURE / "results" / "main.bicep").read_text(encoding="utf-8")
    block = bicep[bicep.index("var columns = ["):bicep.index("resource workspace")]
    return set(re.findall(r"name: '(\w+)'", block))


def all_panels(panels):
    for p in panels:
        yield p
        yield from all_panels(p.get("panels", []))


def la_queries():
    for v in DASH["templating"]["list"]:
        q = v.get("query")
        if isinstance(q, dict) and "azureLogAnalytics" in q:
            yield f"variable {v['name']}", q["azureLogAnalytics"]["query"]
    for p in all_panels(DASH["panels"]):
        for t in p.get("targets", []):
            if "azureLogAnalytics" in t:
                yield p["title"], t["azureLogAnalytics"]["query"]


# Words in a query that are not column references: KQL operators and keywords, macros, the result
# column names the queries make (aliases, collected per query below) and table names.
KQL_WORDS = set("""
where summarize by extend project order asc desc join kind leftouter on and or not in has startswith
between take distinct count true false null real datetime let typeof string int bool dynamic matches regex top
HarnessResults_CL PrimaryResult
""".split())


def column_refs(kql: str) -> set[str]:
    q = re.sub(r'@?"(?:[^"\\]|\\.)*"', '""', kql)          # string literals
    q = re.sub(r"'(?:[^'\\]|\\.)*'", "''", q)
    q = re.sub(r'\[""\]', "", q)                           # ["Display name"] (now empty)
    q = re.sub(r"\$__\w+|\$\w+", "", q)                     # Grafana macros and variables
    aliases = set(re.findall(r"\b(\w+)\s*=(?!=|~)", q))      # X = ... (not == or =~)
    refs = set()
    for m in re.finditer(r"(?<![\w.])([A-Za-z_]\w*)\b(?!\s*\()", q):
        w = m.group(1)
        if w in KQL_WORDS or w in aliases:
            continue
        refs.add(w)
    return refs


def test_generated_file_is_current():
    assert B.build() == DASH, "run python3 harness/azure/grafana/build_dashboard.py"


def test_fits_bicep_load_json_content():
    assert len((GRAFANA / "dashboard.json").read_text(encoding="utf-8")) < 1_000_000


def test_harness_queries_use_declared_columns():
    cols = schema_columns()
    assert {"alert_title", "latest_version"} <= cols and not {"title", "latest"} & cols
    bad = {}
    for title, kql in la_queries():
        if "HarnessResults_CL" not in kql:
            continue
        missing = column_refs(kql) - cols - {"TimeGenerated"}
        if missing:
            bad[title] = sorted(missing)
    assert not bad, f"columns not in main.bicep: {bad}"


def test_column_check_catches_reserved_names():
    assert "title" in column_refs('HarnessResults_CL | project Alert = title')
    assert "alert_title" in column_refs('HarnessResults_CL | project Alert = alert_title')
    assert "latest" not in column_refs('HarnessResults_CL | where x == "latest"')


@pytest.mark.parametrize("name", ["ds", "sub", "workspace", "repository", "workflow", "status", "state"])
def test_variables_present(name):
    assert name in {v["name"] for v in DASH["templating"]["list"]}


def test_state_defaults_to_open_and_time_range_is_set():
    state = next(v for v in DASH["templating"]["list"] if v["name"] == "state")
    assert state["current"]["value"] == "Open"
    assert DASH["time"]["from"].startswith("now-")


def test_no_hard_coded_workspace_or_subscription():
    text = (GRAFANA / "dashboard.json").read_text(encoding="utf-8")
    assert not re.search(r"/subscriptions/[0-9a-f]{8}", text, re.I)
    assert not re.search(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", text, re.I)
    assert B.DEFAULT_SUBSCRIPTION in text and B.DEFAULT_WORKSPACE in text
    bicep = (GRAFANA / "dashboard.bicep").read_text(encoding="utf-8")
    assert B.DEFAULT_SUBSCRIPTION in bicep and B.DEFAULT_WORKSPACE in bicep


def test_every_query_goes_through_the_variables():
    for p in all_panels(DASH["panels"]):
        for t in p.get("targets", []):
            assert t["datasource"] == {"type": "grafana-azure-monitor-datasource", "uid": "${ds}"}
            if "azureLogAnalytics" in t:
                assert t["azureLogAnalytics"]["resources"] == ["$workspace"]
            else:
                assert t["subscriptions"] == ["$sub"]


def test_layout_glossary_tiles_then_alerts_then_rows():
    top = DASH["panels"]
    glossary = top[0]
    assert glossary["type"] == "row" and glossary["collapsed"] is True and glossary["panels"][0]["type"] == "text"
    for word in ("PASS", "INFRA", "WARN", "NOT_CONFIGURED", "Acknowledged", "Sev0", "KEV", "GHSA", "EST-", "HX-"):
        assert word in glossary["panels"][0]["options"]["content"], word
    stats = [p for p in top if p["type"] == "stat"]
    assert len(stats) >= 5 and len({p["gridPos"]["y"] for p in stats}) == 1
    alerts = next(p for p in top if p["title"] == "Recent important alerts")
    assert alerts["gridPos"]["y"] == stats[0]["gridPos"]["y"] + stats[0]["gridPos"]["h"]
    assert "Sent to" in alerts["targets"][0]["azureLogAnalytics"]["query"]
    rows = [p["title"] for p in top if p["type"] == "row"]
    assert rows == ["What the words mean", "PR gates", "Advisories", "Identity (Azure alerts)", "Versions and updates"]


def test_every_column_link_is_a_real_data_link_opening_a_new_tab():
    """No data source link (Logs query blade) survives; each data link points at a link_* column the query makes."""
    n = 0
    for p in all_panels(DASH["panels"]):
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
    assert n >= 30


def test_multi_value_variables_send_all_for_contains():
    for v in DASH["templating"]["list"]:
        if v.get("multi"):
            assert v["includeAll"] and v["allValue"] == "all", v["name"]


def test_colours_are_value_mappings_never_green_by_default():
    words = B.STATUS_COLOURS
    assert words["Sev0"] == "red" and words["Sev1"] == "orange" and words["Sev2"] == "yellow"
    assert words["Sev3"] == "blue" and words["New"] == "red" and words["Acknowledged"] == "orange"
    assert words["Closed"] == "green" and words["INFRA"] == "orange" and words["FAIL"] == "red"
    for p in all_panels(DASH["panels"]):
        if p["type"] == "table":
            assert p["fieldConfig"]["defaults"]["color"] == {"mode": "fixed", "fixedColor": "transparent"}, p["title"]


def test_tabs_layout_has_the_same_panels():
    v2 = B.build("tabs")
    tabs = [t["spec"]["title"] for t in v2["layout"]["spec"]["tabs"]]
    assert tabs == ["Overview", "PR gates", "Advisories", "Identity (Azure alerts)", "Versions and updates", "What the words mean"]
    v1_panels = [p for p in all_panels(DASH["panels"]) if p["type"] != "row"]
    assert len(v2["elements"]) == len(v1_panels)
    assert {v["spec"]["name"] for v in v2["variables"]} == {v["name"] for v in DASH["templating"]["list"]}


def test_tables_sort_newest_first_page_and_colour_statuses():
    tables = [p for p in all_panels(DASH["panels"]) if p["type"] == "table"]
    assert tables
    for p in tables:
        assert p["options"]["footer"]["enablePagination"] is True
        words = p["fieldConfig"]["defaults"]["mappings"][0]["options"]
        assert {"PASS", "FAIL", "INFRA", "WARN", "NOT_CONFIGURED"} <= set(words)
    by_title = {p["title"]: p for p in tables}
    assert by_title["Pages sent (alerts that paged the on-duty person)"]["options"]["sortBy"] == [
        {"displayName": "Time", "desc": True}]


def test_queries_mode_fills_every_macro():
    out = list(B.queries())
    assert len(out) >= 20
    for title, kind, q in out:
        assert not re.search(r"\$[A-Za-z_]", q), (title, q)


def test_outcome_chart_series_have_fixed_colours_and_error_label():
    p = next(p for p in all_panels(DASH["panels"]) if p["title"] == "Check results over time")
    assert p["fieldConfig"]["defaults"]["displayName"] == "${__field.labels.outcome}"
    colours = {o["matcher"]["options"]: o["properties"][0]["value"]["fixedColor"]
               for o in p["fieldConfig"]["overrides"][1:]}
    assert colours == {"PASS": "green", "FAIL": "red", "BLOCK": "red", "ERROR": "orange", "WARN": "yellow",
                       "NOT_CONFIGURED": "text"}
    assert '"INFRA", "ERROR"' in p["targets"][0]["azureLogAnalytics"]["query"]


def test_infra_is_shown_as_error():
    assert B.STATUS_MAPPINGS[0]["options"]["INFRA"]["text"] == "ERROR"
    status = next(v for v in DASH["templating"]["list"] if v["name"] == "status")
    assert {"text": "ERROR", "value": "INFRA", "selected": False} in status["options"]
    assert "ERROR** (stored as INFRA)" in B.GLOSSARY


def test_heartbeat_takes_result_from_the_latest_run():
    p = next(p for p in all_panels(DASH["panels"]) if p["title"].startswith("Heartbeat"))
    q = p["targets"][0]["azureLogAnalytics"]["query"]
    assert "by workflow, run_id" in q and "arg_max(TimeGenerated, run_id, Overall" in q
    assert 'LastSuccess = maxif(TimeGenerated, Overall == "PASS")' in q
