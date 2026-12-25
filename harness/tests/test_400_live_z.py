"""4.0.0-beta.5 group Z: findings from deploying github-dashboards revision 8 to the test estate.

1. Two Issues panels read the column `title`, a Kusto reserved word, and failed to parse: the offline
   lint now refuses a reserved word used bare as a column, on every panel query.
2. panel_queries.py --si-plants compared the text az returns ("50") with a number.
3. --si-plants checks all nine Issues panels, not six.
4. USING section 11 (beta.3 to beta.4, step 4) says when core must be redeployed and what upgrade does.
5. setup.sh status shows the deployed revision beside this release's."""
from __future__ import annotations

import importlib.util
import json
import re
from pathlib import Path

import pytest

import test_340_steps as ST

HARNESS = Path(__file__).resolve().parents[1]
AZURE = HARNESS / "azure"
LIVE = HARNESS / "validate" / "live"
USING = (HARNESS / "docs" / "USING.md").read_text(encoding="utf-8")
HEALTH = json.loads((AZURE / "dashboards" / "health.json").read_text(encoding="utf-8"))


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


B = _load("build_dashboard_lz", AZURE / "dashboards" / "build_dashboard.py")
PQ = _load("panel_queries_lz", LIVE / "panel_queries.py")


# ------------------------------------------------------------------------------ 1. reserved words in KQL

# Live parse probes (review of PR 314, Log Analytics): each refused query failed with SYN0002, each
# accepted one parsed.
@pytest.mark.parametrize("q", [
    "T | project Title = title",
    "T | extend t = strcat(title, 'x')",
    "T | where title == 'a'",
    "T | extend t = d.title",
    "T | join (U) on $left.title == $right.title",
    "T | project o = n-title",
    "T | project o = accumulate",
    "T | extend t = title",
    "T | project time = 1h",
    "T | summarize by time, title",
    "T | summarize by time",
    "T | project f = first, l = last, g = flags",
    "T | where set == 1 or sample == 2",
    "T | project kind = 1",
    "T | project flags = 1",
    "T | order by x desc | project o = last",
    'let X = datatable(kind: string) ["a"];\nX',
])
def test_lint_refuses_a_reserved_word_used_as_a_column(q):
    errs = B.lint(q)
    assert any("reserved word" in e for e in errs), (q, errs)


@pytest.mark.parametrize("q", [
    "T | project Title = ['title']",
    "T | extend t = d['title']",
    "T | project Title = issue_title",
    'T | where x == "title" and y == \'kind\'',
    "T | join kind=inner (U) on a | lookup kind = leftouter W on b",
    "T | union withsource=s kind=outer U",
    "T | join hint.strategy=broadcast kind=inner (U) on a",
    "T | parse kind=regex x with a",
    "T | where kind == 'a' | project k = kind, j = d.kind",
    "T | summarize count() by series",
    "T | project legend, xtitle, source, type, id, stage, state",
    "T | sample 10 | sample-distinct 3 of a",
    "set notruncation;\nT | take 1",
    "T // the title of it\n| take 1",
    'T | project ["title of it"] = alert_title',
    "T | order by x desc nulls last, y asc nulls first",
    "T | top 3 by x asc nulls first | sort by y nulls last",
    "resources | where kind =~ 'StorageV2' and kind !~ 'x'",
    "let u = union kind=outer A, B;\nu | take 1",
    "T | parse kind=regex flags=Ui msg with 'a' x",
    'T | project title = "a"',                          # PR 314 R4: valid live
    "T | extend title = alert_title",
    'let X = datatable(title: string, d: time) ["a", 1h];\nX',
    'T | render timechart with (title="x", ytitle="y")',
])
def test_lint_accepts_quoted_names_strings_the_kind_parameter_and_words_that_parse(q):
    assert B.lint(q) == [], q


def test_the_beta4_issue_panel_query_is_refused_and_the_fixed_one_is_not():
    old = "nowIssues\n| project Repository = repo, Issue = issue_number, Title = title, State"
    assert any("'title'" in e for e in B.lint(old))
    assert B.reserved_refs(old) == ["title"]


def test_no_panel_query_of_any_dashboard_uses_a_reserved_word_bare():
    bad = [(k, t, w) for k, t, _, q in B.queries() for w in B.reserved_refs(q)]
    assert bad == []
    n = sum(1 for _ in B.queries())
    assert n > 80       # every dashboard, every panel and variable query


def test_the_two_title_panels_read_issue_title():
    for title in ("Issues that need a person, and why", "Open harness issues (oldest first)"):
        q = next(q for k, t, _, q in B.queries() if t == title)
        assert "Title = issue_title" in q and "issue_title = alert_title" in q, title
        assert not re.search(r"(?<![\w.\['])title\b", re.sub(r'"[^"]*"', '""', q)), title


def test_health_json_is_regenerated():
    assert json.loads(json.dumps(B.build("health"))) == HEALTH


# ------------------------------------------------------------------------------ 2. az returns text

def _texted(rows):
    """Rows as `az monitor log-analytics query -o json` returns them: every cell a string."""
    return [{k: str(v) for k, v in r.items()} for r in rows]


def test_tasks_per_category_accepts_the_text_az_returns():
    what, ok = PQ.SI_CHECKS["Tasks per category: accepted and rejected, attempts, time, cost"]
    row = {"Category": "dependency-fix", "Merged": 1, "Rejected": 1, "Accepted (%)": 50, "Attempts per task": 1.5}
    assert ok([row]) and ok(_texted([row]))
    assert ok(_texted([{**row, "Accepted (%)": 50.0}]))
    assert not ok(_texted([{**row, "Accepted (%)": 51}]))
    assert not ok(_texted([{**row, "Attempts per task": 2}]))


def test_same_compares_numbers_as_numbers_and_text_as_text():
    assert PQ._same("50", 50) and PQ._same("1.5", 1.5) and PQ._same("50.0", 50) and PQ._same("x", "x")
    assert not PQ._same("50", 5) and not PQ._same("", 0) and not PQ._same(None, 0) and not PQ._same("a", "b")


# ------------------------------------------------------------------------------ 3. all Issues panels checked

def _row_panels(row_title: str):
    panels = HEALTH["panels"]
    i = next(n for n, p in enumerate(panels) if p["type"] == "row" and p["title"] == row_title)
    out = []
    for p in panels[i + 1:]:
        if p["type"] == "row":
            break
        out.append(p)
    return out


def test_si_plants_check_every_issues_panel_with_a_query():
    queried = {p["title"] for p in _row_panels("Issues") if p.get("targets")}
    assert len(queried) == 9, sorted(queried)
    assert queried <= set(PQ.SI_CHECKS), sorted(queried - set(PQ.SI_CHECKS))


def test_si_plants_print_the_three_new_panels():
    titles = {t for t, _ in PQ.si_queries(AZURE / "dashboards" / "health.json")}
    for t in ("Issues opened and closed per week", "Agent pull request outcomes per week", "Open harness issues (oldest first)"):
        assert t in titles


def _check(title):
    return PQ.SI_CHECKS[title][1]


def test_issues_per_week_check_adds_up_the_weeks():
    ok = _check("Issues opened and closed per week")
    good = [{"TimeGenerated": "w1", "Event": "opened", "Issues": 1}, {"TimeGenerated": "w2", "Event": "opened", "Issues": 1},
            {"TimeGenerated": "w2", "Event": "closed", "Issues": 1}]
    assert ok(good) and ok(_texted(good))
    assert not ok(good[:1] + good[2:])                       # only one opened
    assert not ok(good[:2])                                  # nothing closed


def test_pr_outcomes_per_week_check_needs_each_outcome_once():
    ok = _check("Agent pull request outcomes per week")
    good = [{"Outcome": o, "PRs": 1} for o in ("merged", "rejected", "rolled back")]
    assert ok(good) and ok(_texted(good))
    assert not ok(good[:2])
    assert not ok(good + [{"Outcome": "merged", "PRs": 1}])  # 33 counted as merged too


def test_open_issues_check_needs_the_titles_and_never_the_closed_issue():
    ok = _check("Open harness issues (oldest first)")
    good = [{"Issue": 21, "Title": "Planted task", "Mode": "agent task"},
            {"Issue": 22, "Title": "Planted task", "Mode": "agent task"},
            {"Issue": 24, "Title": "Planted task", "Mode": "issue only"}]
    assert ok(good) and ok(_texted(good))
    assert not ok([{**r, "Title": ""} for r in good])        # the title column empty
    assert not ok(good[:2] + [{"Issue": 25, "Title": "Planted task", "Mode": "agent task"}])


def test_need_a_person_check_needs_the_title():
    ok = _check("Issues that need a person, and why")
    good = [{"Issue": 22, "State": "stopped", "Title": "Planted task", "Why": "x (same_failure)"},
            {"Issue": 24, "State": "needs a person", "Kind": "coverage gap", "Title": "Planted task"},
            {"Issue": 21, "State": "ready for review", "Title": "Planted task"}]
    assert ok(good) and ok(_texted(good))
    assert not ok([{**good[0], "Title": None}] + good[1:])
    assert not ok(_texted([{**good[0], "Why": "x (other_reason)"}] + good[1:]))   # az text rows: Why checked
    assert not ok(_texted([{**good[0], "Why": ""}] + good[1:]))


def test_planted_open_issues_carry_the_title_the_checks_expect():
    rows = [r for r in PQ.si_rows() if r.get("RecordType") == "self_improve_issue" and r.get("issue_number")]
    assert rows and all(r["alert_title"] == "Planted task" for r in rows)


# ------------------------------------------------------------------------------ 4. USING section 11

def _beta4_step4() -> str:
    block = USING[USING.index("**Upgrading from 4.0.0-beta.3 to 4.0.0-beta.4**"):]
    return block[block.index("\n4. "):block.index("\n5. ")]


def test_using_beta4_step4_says_when_core_is_needed_and_what_upgrade_does():
    s = re.sub(r"\s+", " ", _beta4_step4())
    assert "(no step `core` redeploy" not in s
    assert "HARNESS_AZURE_SCHEMA` 3" in s and "runs `setup.sh core` first" in s
    assert "**Issues** and **Self-improvement** panels show an error" in s
    assert "W-4" in s
    assert "always redeploys `github-alerts` and `github-dashboards`" in s
    assert "`core` or `notify` too when their revision rose" in s
    assert "`setup.sh github-dashboards` alone is the narrow path" in s


def test_a_3x_core_is_behind_this_release_so_upgrade_redeploys_it():
    """The doc's claim: a 3.x core records a lower revision than this release ships."""
    core = next(s for s in ST.QUESTIONS["steps"] if s["id"] == "core")
    assert core["revision"] >= 2       # 3.4.x shipped core revision 1


# ------------------------------------------------------------------------------ 5. setup.sh status revisions

def _status_line(out: str, step: str) -> str:
    line = [x for x in out.splitlines() if re.match(rf"^ {re.escape(step)}\s", x)]
    assert line, out
    return line[0]


def test_status_shows_core_current_and_the_release_revision_of_the_github_part(tmp_path):
    sb = ST.Sandbox(tmp_path, {"ACTIVITY_LOG_IN_WORKSPACE": "yes"})
    p, calls = sb.run(["status"])
    assert p.returncode == 0, p.stdout + p.stderr
    assert re.search(r"^ step\s+part\s+state\s+revision$", p.stdout, re.M)
    assert f"deployed {ST.CORE_REV} (current)" in _status_line(p.stdout, "core")
    rev = next(s["revision"] for s in ST.QUESTIONS["steps"] if s["id"] == "github-dashboards")
    assert f"this release {rev} (not recorded" in _status_line(p.stdout, "github-dashboards")
    assert ST.writes(calls) == []


@pytest.mark.parametrize("deployed, want", [("1", "deployed 1, this release {r}: run harness/azure/setup.sh upgrade (or core)"),
                                            ("", "deployed unknown, this release {r}: run harness/azure/setup.sh upgrade")])
def test_status_names_upgrade_when_core_is_behind(tmp_path, deployed, want):
    sb = ST.Sandbox(tmp_path, {"ACTIVITY_LOG_IN_WORKSPACE": "yes"})
    p, calls = sb.run(["status"], env={"STUB_REV_harness_core": deployed})
    assert p.returncode == 0, p.stdout + p.stderr
    assert want.format(r=ST.CORE_REV) in _status_line(p.stdout, "core")
    assert ST.writes(calls) == []


def test_lint_accepts_kind_on_make_series_and_mv_expand():
    assert B.lint("T | mv-expand kind=array x | make-series kind=nonempty c = count() on t step 1d") == []


def test_using_and_changelog_say_upgrade_always_pages_w4():
    s = re.sub(r"\s+", " ", _beta4_step4())
    assert "`setup.sh upgrade` pages W-4 (monitoring changed) once in any case" in s
    assert "`setup.sh github-dashboards` alone does not page" in s
    cl = re.sub(r"\s+", " ", (HARNESS / "CHANGELOG.md").read_text(encoding="utf-8"))
    # 4.0.0-beta.5 (#328): W-4 is keyed by resource type, so an upgrade pages once per resource type it writes.
    assert "`setup.sh upgrade` pages W-4 once for each resource type it writes (it redeploys the alert rules)" in cl


def test_github_dashboards_revision_rose_with_this_change():
    import subprocess
    import sys
    p = subprocess.run([sys.executable, "-I", str(AZURE / "lib" / "questions.py"), "--json"], capture_output=True, text=True)
    assert p.returncode == 0, p.stderr
    step = next(s for s in json.loads(p.stdout)["steps"] if s["id"] == "github-dashboards")
    assert step["revision"] >= 9      # beta.4 shipped revision 8; the Issues title fix changes health.json
