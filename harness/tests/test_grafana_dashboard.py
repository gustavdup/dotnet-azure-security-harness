"""The Grafana dashboard (harness/azure/grafana): generated file current, valid, portable, and every
HarnessResults_CL query uses only columns that harness/azure/main.bicep declares."""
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
    bicep = (AZURE / "main.bicep").read_text(encoding="utf-8")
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
between take distinct count true false null real datetime let typeof string int bool dynamic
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


def test_fits_bicep_load_text_content():
    assert len((GRAFANA / "dashboard.json").read_text(encoding="utf-8")) < 131072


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
    assert "/subscriptions/" not in text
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


def test_layout_tiles_then_alerts_then_rows():
    top = DASH["panels"]
    stats = [p for p in top if p["type"] == "stat"]
    assert len(stats) >= 5 and all(p["gridPos"]["y"] == 0 for p in stats)
    alerts = next(p for p in top if p["title"] == "Recent important alerts")
    assert alerts["gridPos"]["y"] == stats[0]["gridPos"]["h"]
    assert "Sent to" in alerts["targets"][0]["azureLogAnalytics"]["query"]
    rows = [p["title"] for p in top if p["type"] == "row"]
    assert rows == ["PR gates", "Advisories", "Identity (Azure alerts)", "Versions and updates"]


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
