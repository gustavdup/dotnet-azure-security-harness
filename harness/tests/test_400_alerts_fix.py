"""4.0.0-beta.5: alert rules fire once per row, and the KQL lint reads the alert rule queries.

1. W-4 paged twice after `setup.sh core` (live, 24 Dec; the same pairs on 21 and 22 Dec): its query
   looked back 20 minutes on a 15-minute schedule (3.3.0 M29), so a row ingested in the 5-minute
   overlap was read by two runs. Every stateless scheduled rule now reads exactly one period of
   ingestion time that ends lagMinutes ago; the windows of two runs meet and never overlap. W-4 and
   page-not-acknowledged also keep one row per change (CorrelationId) or per alert (dedup_key).
2. The SI-4 rule shipped `extend last = ...`, which Kusto refuses (SYN0002 at 'last'). The lint in
   build_dashboard.py knew `last` but only read dashboard queries; it now reads every rule query.
"""
from __future__ import annotations

import importlib.util
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
AZ = ROOT / "harness" / "azure"
LIVE = ROOT / "harness" / "validate" / "live"
sys.path.insert(0, str(AZ / "dashboards"))
import build_dashboard as B  # noqa: E402


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


K = _load("rules_kql_fix", LIVE / "rules_kql.py")
V = _load("vpn_kql_fix", LIVE / "vpn_kql.py")

# Rules that are exempt from the one-period window because they dedupe by state: stateful
# (autoMitigate) rules fire once per dimension value (repo, job) or once while a table is silent, and
# stay fired until the condition clears. A new stateful rule must be added here on purpose.
STATEFUL = {
    "repo-watch-missed", "repo-nightly-missed", "collector-missed", "estate-jobs-missed",
    "si3-stops-this-week", "si4-weekly-run-missed",
    "w4b-entra-audit-log-silent", "w4c-activity-log-silent", "v0-vpn-source-silent",
}

# A window on an ingestion time (or a first-seen time derived from it): `X > ago(Am) and X <= ago(Bm)`.
WINDOW = re.compile(r"(\w+(?:\(\))?) > ago\((\d+)m\) and \1 <= ago\((\d+)m\)")


def _minutes(iso: str) -> int:
    m = re.fullmatch(r"PT(\d+)([MH])", iso)
    return int(m.group(1)) * (60 if m.group(2) == "H" else 1)


def _default_minutes(src: str) -> int:
    return int(re.search(r"^param evaluationFrequencyMinutes int = (\d+)", src, re.M).group(1))


def _blocks(src: str):
    for m in re.finditer(r"suffix: '([^']+)'(.*?)(?=suffix: '|\n\]|\Z)", src, re.S):
        yield m.group(1), m.start(), m.group(2)


def scheduled_rules():
    """(file, rule, frequency in minutes, stateful, query) for every scheduled query rule the harness
    ships, with the template defaults substituted and ingestion_time() kept."""
    out = []
    over = {"expectedRepos": ["o/a"], "dailyWatchRepos": [], "estateRepo": "o/harness"}
    # github part: every entry of `rules` has its frequency and stateful flag.
    src = (AZ / "github/alerts.bicep").read_text()
    qs = K.Template(str(AZ / "github/alerts.bicep"), over).rules()
    for name, _pos, body in _blocks(src):
        f = re.search(r"\n\s*frequency: (\S+)", body).group(1)
        freq = _default_minutes(src) if f == "freq" else _minutes(f.strip("'"))
        out.append(("github/alerts.bicep", name, freq, "stateful: true" in body, qs[name]))
    # core part: page-not-acknowledged runs at `frequency`, stateless.
    src = (AZ / "notify/notify.bicep").read_text()
    for name, q in K.Template(str(AZ / "notify/notify.bicep"), over).rules().items():
        out.append(("notify/notify.bicep", name, _default_minutes(src), False, q))
    # estate part: `rules` run at `frequency` with autoMitigate false; `silentRules` hourly, stateful.
    src = (AZ / "estate/alerts.bicep").read_text()
    qs = K.Template(str(AZ / "estate/alerts.bicep"), over).rules()
    silent_at = src.index("var silentRules")
    assert "evaluationFrequency: frequency" in src and "evaluationFrequency: 'PT1H'" in src
    for name, pos, _body in _blocks(src):
        if name not in qs:
            continue                                        # W-4c export changed: an Activity Log alert
        silent = pos > silent_at
        out.append(("estate/alerts.bicep", name, 60 if silent else _default_minutes(src), silent, qs[name]))
    # VPN rules (estate-vpn): each entry has its frequency and stateful flag.
    src = (AZ / "estate/vpn.bicep").read_text()
    vq = V.Tree(str(ROOT)).rules
    for name, _pos, body in _blocks(src.split("var rules = [")[1]):
        f = re.search(r"\n\s*frequency: ([^\n]+)", body).group(1).strip()
        freq = _default_minutes(src) if f == "frequency" else None    # V-0 is conditional and stateful
        out.append(("estate/vpn.bicep", name, freq, "stateful: true" in body, vq[name]))
    # The team rule example (estate/team-rule.example.bicep): one rule a team copies.
    src = (AZ / "estate/team-rule.example.bicep").read_text()
    period = _default_minutes(src)
    fresh = re.search(r"^var fresh = '(.*)'$", src, re.M).group(1).replace("${evaluationFrequencyMinutes + 5}", str(period + 5))
    query = re.search(r"^var query = '''\n(.*?)'''", src, re.S | re.M).group(1).replace("__FRESH__", fresh)
    assert "evaluationFrequency: 'PT${evaluationFrequencyMinutes}M'" in src and "autoMitigate: false" in src
    out.append(("estate/team-rule.example.bicep", "team-rule", period, False, query))
    return out


RULES = scheduled_rules()


def test_the_rule_list_is_complete():
    names = {r[1] for r in RULES}
    for must in ("w4-monitoring-changed", "page-not-acknowledged", "w1-privileged-role-added", "si4-weekly-run-missed",
                 "item-overdue", "exploited-vulnerability-overdue", "main-verdict-missing", "v1-vpn-country-not-allowed",
                 "v2-vpn-impossible-travel", "v3-vpn-repeated-failures", "team-rule"):
        assert must in names
    # every rule the live runners know (github, core, estate parts; VPN), plus the team example
    assert len(RULES) == len(K.Tree(str(ROOT), "ws", "sub", ["o/a"], []).rules) + len(V.Tree(str(ROOT)).rules) + 1


def test_every_scheduled_rule_reads_one_period_unless_it_dedupes_by_state():
    """The lookback of a stateless rule equals its frequency: its query keeps rows whose ingestion
    time (or first-seen time) is in (now - frequency - lag, now - lag]. Longer looks at a row twice
    (the W-4 double page), shorter misses rows. Stateful rules are the explicit STATEFUL list."""
    stateful = {name for _f, name, _p, st, _q in RULES if st}
    assert stateful == STATEFUL
    for f, name, period, st, q in RULES:
        if st:
            continue
        windows = WINDOW.findall(q)
        assert windows, f"{f} {name}: no one-period ingestion window in {q[:300]}"
        for col, since, until in windows:
            assert int(since) - int(until) == period, f"{f} {name}: {col} window {since}m..{until}m on a {period}-minute schedule"
            assert 2 <= int(until) <= 10, f"{f} {name}: lag {until}m"
        # no open-ended freshness filter on an ingestion time next to the window
        for col in ("ingestion_time()", "Ingested", "LastIngested", "first_seen", "first_overdue"):
            for m in re.finditer(r"(?<!\w)" + re.escape(col) + r" > ago\((\d+)m\)(?! and " + re.escape(col) + r" <= )", q):
                raise AssertionError(f"{f} {name}: open-ended {m.group(0)}")


def test_consecutive_runs_read_every_ingestion_time_exactly_once():
    """Runs every period P read (t - P - lag, t - lag]: every ingestion time between the first and
    the last run is read by exactly one run, whatever the phase of the runs."""
    t0 = datetime(2026, 12, 24, 9, 1, 43, tzinfo=timezone.utc)
    for period in sorted({p for _f, _n, p, st, _q in RULES if not st}):
        lag = 5
        runs = [t0 + timedelta(minutes=period * k) for k in range(12)]
        for s in range(0, period * 8 * 60, 37):
            x = runs[1] + timedelta(seconds=s)
            hits = [t for t in runs if t - timedelta(minutes=period + lag) < x <= t - timedelta(minutes=lag)]
            assert len(hits) == 1, (period, x, hits)


def test_run_drift_leaves_only_a_sliver_as_wide_as_the_drift():
    """Azure does not start runs exactly one period apart. One run 60 s off its slot reads 60 s twice
    on one side and leaves 60 s unread on the other: the residual is as wide as the drift, not the
    5 minutes of every period the old overlap read twice (known trade-off, stated in the PR)."""
    period, lag = 15, 5
    t0 = datetime(2026, 12, 24, 9, 1, 43, tzinfo=timezone.utc)
    for drift in (-60, 60):
        runs = [t0, t0 + timedelta(minutes=period, seconds=drift), t0 + timedelta(minutes=2 * period)]
        counts = {}
        for s in range(0, period * 60 * 3):     # the three windows, first start to last end
            x = t0 - timedelta(minutes=period + lag) + timedelta(seconds=s, milliseconds=500)
            n = sum(1 for t in runs if t - timedelta(minutes=period + lag) < x <= t - timedelta(minutes=lag))
            counts[n] = counts.get(n, 0) + 1
        assert counts.get(2, 0) == abs(drift) and counts.get(0, 0) == abs(drift), (drift, counts)


def test_w4_pages_once_per_change_and_the_backup_once_per_alert():
    """W-4 keeps the first row of each change (CorrelationId) over its whole 2-hour window and pages
    only when that first row is in this run's window; page-not-acknowledged does the same per alert."""
    q = next(r[4] for r in RULES if r[1] == "w4-monitoring-changed")
    assert "| summarize first_seen = min(ingestion_time()), arg_min(TimeGenerated," in q and "by CorrelationId" in q
    assert q.index("by CorrelationId") < q.index("first_seen > ago(20m) and first_seen <= ago(5m)")
    assert "ingestion_time() >" not in q                    # no filter before the first row is found
    q = next(r[4] for r in RULES if r[1] == "page-not-acknowledged")
    assert "summarize first_seen = min(ingestion_time()), arg_min(TimeGenerated, check_id) by dedup_key" in q
    assert "first_seen > ago(20m) and first_seen <= ago(5m)" in q


def _w4_runs(rows, runs, lag=5, period=15, window_h=2):
    """Python copy of the W-4 query: rows are (correlation id, ingestion time)."""
    fired = []
    for t in runs:
        first = {}
        for cid, ing in rows:
            if t - timedelta(hours=window_h) < ing <= t:
                first[cid] = min(first.get(cid, ing), ing)
        hit = sorted(c for c, f in first.items() if t - timedelta(minutes=period + lag) < f <= t - timedelta(minutes=lag))
        if hit:
            fired.append((t, hit))
    return fired


def test_w4_model_setup_core_rows_spread_over_two_windows_page_once():
    """24 Dec: setup core wrote the data collection rule and the results table; the rows were
    ingested minutes apart. Runs at 09:01:43 + 15k. One change (one CorrelationId) pages once; a
    second, separate change pages once more."""
    t0 = datetime(2026, 12, 24, 9, 1, 43, tzinfo=timezone.utc)
    runs = [t0 + timedelta(minutes=15 * k) for k in range(10)]
    core = [("c1", datetime(2026, 12, 24, 9, 9, 0, tzinfo=timezone.utc)),
            ("c1", datetime(2026, 12, 24, 9, 13, 30, tzinfo=timezone.utc)),
            ("c1", datetime(2026, 12, 24, 9, 24, 0, tzinfo=timezone.utc))]
    assert len(_w4_runs(core, runs)) == 1
    other = core + [("c2", datetime(2026, 12, 24, 10, 0, 0, tzinfo=timezone.utc))]
    fired = _w4_runs(other, runs)
    assert [h for _t, h in fired] == [["c1"], ["c2"]]


# ----------------------------------------------------------------------------------- KQL lint

OLD_SI4 = ('HarnessResults_CL | where TimeGenerated > ago(2d) and RecordType == "self_improve_status" | summarize '
           'arg_max(TimeGenerated, switch_state, last_run) by repo | where switch_state == "on" | extend last = '
           'todatetime(last_run) | where isnull(last) or last < now() - 8d | project repo, last_run')


def test_lint_catches_the_shipped_si4_query():
    assert any("'last'" in e for e in B.lint(OLD_SI4))


def test_every_alert_rule_query_passes_the_lint():
    """CI fails on a rule query Kusto would refuse to parse in the classes the lint knows (reserved
    word as a column, unclosed string, unknown operator, unbalanced brackets)."""
    for f, name, _p, _st, q in RULES:
        assert B.lint(q) == [], (f, name, B.lint(q))
    si4 = next(r[4] for r in RULES if r[1] == "si4-weekly-run-missed")
    assert B.reserved_refs(si4) == []


def test_lint_reads_comments_and_strings_in_one_pass():
    # an apostrophe in a // comment is not a string (W-1 and W-2 have such comments)
    assert B.lint("AuditLogs\n// the target's displayName\n| where a == 1") == []
    # a reserved word after such a comment is still found
    assert B.reserved_refs("T\n// it's here\n| extend last = 1") == ["last"]
    # // inside a string is not a comment
    assert B.lint("T | where u == 'https://x//y' | extend first = 1") != []
    assert B.lint("T | where u == 'https://x//y'") == []
    # $left and $right of a join are KQL, not a Grafana variable
    assert B.lint("a | join kind=inner (b) on $left.K == $right.K") == []
    assert B.lint("a | where r == $repo") != []


def test_reserved_list_is_parser_keywords_only():
    """Each listed word is a Kusto keyword the parser does not take as an identifier by default
    (Kusto.Language SyntaxFacts.cs, no canBeIdentifier) and failed a live parse probe (PR 314)."""
    for w in ("last", "first", "title", "time", "set", "flags", "sample", "accumulate"):
        assert w in B.RESERVED_WORDS
        assert B.reserved_refs(f"T | extend {w} = 1") == [w]
        assert B.reserved_refs(f"T | extend ['{w}'] = 1") == []
    # keywords the parser accepts as an identifier are not listed (bin, count, id, step, ...)
    for w in ("bin", "count", "id", "step", "order", "range", "nulls", "with", "typeof"):
        assert w not in B.RESERVED_WORDS


# ----------------------------------------------------------------------------------- live plants

def test_live_plants_sit_inside_the_window():
    """The live runners shadow ingestion_time() with TimeGenerated: a planted event row must be older
    than the lag and younger than period + lag, or the rule cannot see it."""
    lag = int(re.search(r"^var lagMinutes = (\d+)$", (AZ / "github/alerts.bicep").read_text(), re.M).group(1))
    assert lag < K.FRESH_AGE_MIN <= 15 + lag
    assert lag < V.FRESH_AGE_MIN <= V.SETTINGS["evaluationFrequencyMinutes"] + lag
    text = (LIVE / "rules_kql.py").read_text()
    assert 'change="c1"' in text and 'change="c2"' in text and "C-W4 control: a later row of a change already paged" in text
    assert "C-N1 control: the backup was paged for this alert by the previous run" in text
    assert "minutes=3)" not in text
