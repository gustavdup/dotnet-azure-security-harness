"""4.0.0-beta.5: an alert is never missed for run timing, fires once per key, and the KQL lint reads
the alert rule queries.

1. W-4 paged twice after `setup.sh core` (live, 24 Dec; the same pairs on 21 and 22 Dec): its query
   looked back 20 minutes on a 15-minute schedule (3.3.0 M29), so a row in the overlap was read by two
   stateless runs, and a run more than 5 minutes late lost rows. Every event rule now reads the last
   holdMinutes of ingestion time on every run (a large overlap) and is stateful (autoMitigate) with a
   key dimension, so Azure fires each key once: Slot (the ingestion period of a row rule) or the item
   of a keyed rule (W-4 change, backup page alert, overdue item, main run). The review of #328 asked
   for this: a page is never missed, and a duplicate only when deduped.
2. The SI-4 rule shipped `extend last = ...`, which Kusto refuses (SYN0002 at 'last'). The lint in
   build_dashboard.py knew `last` but only read dashboard queries; it now reads every rule query.
"""
from __future__ import annotations

import importlib.util
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
AZ = ROOT / "harness" / "azure"
LIVE = ROOT / "harness" / "validate" / "live"


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# A unique module name: another build_dashboard (harness/lib) is imported by other test files.
B = _load("build_dashboard_alerts_fix", AZ / "dashboards" / "build_dashboard.py")


K = _load("rules_kql_fix", LIVE / "rules_kql.py")
V = _load("vpn_kql_fix", LIVE / "vpn_kql.py")

# Rules that are not event rules, each stateful with its own reason:
ABSENCE = {"w4b-entra-audit-log-silent", "w4c-activity-log-silent", "v0-vpn-source-silent"}   # one alert while silent
CONDITION = {                                         # one alert per key while the condition holds
    "repo-watch-missed": "repo", "repo-nightly-missed": "repo", "collector-missed": "repo",
    "estate-jobs-missed": "workflow", "si3-stops-this-week": "repo", "si4-weekly-run-missed": "repo",
    "v2-vpn-impossible-travel": "Key", "v3-vpn-repeated-failures": "Key",
}
# Every other rule is an event rule: Slot (row rules) or Key (keyed rules).
KEYED = {"w4-monitoring-changed", "page-not-acknowledged", "item-overdue", "exploited-vulnerability-overdue",
         "main-verdict-missing"}

SLOT = re.compile(r"(\w+(?:\(\))?) > ago\((\d+)m\) and bin\(\1, (\d+)m\) \+ \3m <= ago\((\d+)m\) "
                  r"\| extend Slot = tostring\(bin\(\1, \3m\)\)")
HELD = re.compile(r"first_seen > ago\((\d+)m\) and first_seen <= ago\((\d+)m\)")


def _minutes(iso: str) -> int:
    m = re.fullmatch(r"P(\d+)D|PT(\d+)([MH])", iso)
    if m.group(1):
        return int(m.group(1)) * 1440
    return int(m.group(2)) * (60 if m.group(3) == "H" else 1)


def _default_minutes(src: str) -> int:
    return int(re.search(r"^param evaluationFrequencyMinutes int = (\d+)", src, re.M).group(1))


def _blocks(src: str):
    for m in re.finditer(r"suffix: '([^']+)'(.*?)(?=suffix: '|\n\]|\Z)", src, re.S):
        yield m.group(1), m.start(), m.group(2)


def _field(body: str, name: str) -> str:
    return re.search(rf"\n\s*{name}: ([^\n]+)", body).group(1).strip()


def scheduled_rules():
    """(file, rule, frequency minutes, stateful, dimension, window minutes, query) for every scheduled
    query rule the harness ships, template defaults substituted, ingestion_time() kept."""
    out = []
    over = {"expectedRepos": ["o/a"], "dailyWatchRepos": [], "estateRepo": "o/harness"}
    src = (AZ / "github/alerts.bicep").read_text()
    qs = K.Template(str(AZ / "github/alerts.bicep"), over).rules()
    for name, _pos, body in _blocks(src):
        f = _field(body, "frequency")
        freq = _default_minutes(src) if f == "freq" else _minutes(f.strip("'"))
        out.append(("github/alerts.bicep", name, freq, "stateful: true" in body, _field(body, "dimension").strip("'"),
                    _minutes(_field(body, "window").strip("'")), qs[name]))
    src = (AZ / "notify/notify.bicep").read_text()
    esc = src[src.index("resource escalateRule"):]
    esc = esc[:esc.index("\n}\n")]
    for name, q in K.Template(str(AZ / "notify/notify.bicep"), over).rules().items():
        dim = re.search(r"dimensions: \[\s*\{\s*name: '(\w+)'", esc).group(1)
        out.append(("notify/notify.bicep", name, _default_minutes(src), "autoMitigate: true" in esc, dim,
                    _minutes(re.search(r"windowSize: '(\w+)'", esc).group(1)), q))
    src = (AZ / "estate/alerts.bicep").read_text()
    qs = K.Template(str(AZ / "estate/alerts.bicep"), over).rules()
    silent_at = src.index("var silentRules")
    res = src[src.index("resource alertRules"):]
    res = res[:res.index("\n}]")]
    for name, pos, body in _blocks(src):
        if name not in qs:
            continue                                        # W-4c export changed: an Activity Log alert
        if pos > silent_at:
            out.append(("estate/alerts.bicep", name, 60, True, "", _minutes(_field(body, "window").strip("'")), qs[name]))
        else:
            out.append(("estate/alerts.bicep", name, _default_minutes(src), "autoMitigate: true" in res,
                        re.search(r"dimensions: \[\s*\{\s*name: '(\w+)'", res).group(1),
                        _minutes(re.search(r"windowSize: '(\w+)'", res).group(1)), qs[name]))
    src = (AZ / "estate/vpn.bicep").read_text()
    vq = V.Tree(str(ROOT)).rules
    for name, _pos, body in _blocks(src.split("var rules = [")[1]):
        f = _field(body, "frequency")
        freq = _default_minutes(src) if f == "frequency" else None    # V-0 is conditional
        w = _field(body, "window")
        window = 180 if "travelHours" in w else (None if "?" in w else _minutes(w.strip("'")))
        out.append(("estate/vpn.bicep", name, freq, "stateful: true" in body, _field(body, "dimension").strip("'"), window,
                    vq[name]))
    src = (AZ / "estate/team-rule.example.bicep").read_text()
    period = _default_minutes(src)
    fresh = re.search(r"^var fresh = '(.*)'$", src, re.M).group(1).replace("${evaluationFrequencyMinutes}", str(period))
    query = re.search(r"^var query = '''\n(.*?)'''", src, re.S | re.M).group(1).replace("__FRESH__", fresh)
    assert "evaluationFrequency: 'PT${evaluationFrequencyMinutes}M'" in src
    out.append(("estate/team-rule.example.bicep", "team-rule", period, "autoMitigate: true" in src,
                re.search(r"dimensions: \[\s*\{\s*name: '(\w+)'", src).group(1),
                _minutes(re.search(r"windowSize: '(\w+)'", src).group(1)), query))
    return out


RULES = scheduled_rules()
EVENT = [r for r in RULES if r[1] not in ABSENCE and r[1] not in CONDITION]


def test_the_rule_list_is_complete():
    names = {r[1] for r in RULES}
    assert len(names) == len(RULES)
    assert len(RULES) == len(K.Tree(str(ROOT), "ws", "sub", ["o/a"], []).rules) + len(V.Tree(str(ROOT)).rules) + 1
    assert ABSENCE | set(CONDITION) | KEYED <= names
    # every scheduledQueryRules resource of each template is read above (a new one must be added here)
    count = {"github/alerts.bicep": 1, "notify/notify.bicep": 1, "estate/alerts.bicep": 2, "estate/vpn.bicep": 1,
             "estate/team-rule.example.bicep": 1}
    for f, n in count.items():
        assert (AZ / f).read_text().count("'Microsoft.Insights/scheduledQueryRules@") == n, f


def test_every_rule_is_stateful():
    """No stateless scheduled rule is left: a stateless rule that overlaps its runs alerts twice, and one
    that does not loses rows when a run is late (review of #328)."""
    for f, name, _p, stateful, dim, _w, _q in RULES:
        assert stateful, (f, name)
        if name in ABSENCE:
            assert dim == "", name
        elif name in CONDITION:
            assert dim == CONDITION[name], (name, dim)
        else:
            assert dim == ("Key" if name in KEYED else "Slot"), (name, dim)


@pytest.mark.parametrize("rule", EVENT, ids=lambda r: r[1])
def test_event_rule_holds_its_rows_and_keys_them(rule):
    """An event rule reads the last holdMinutes of ingestion time (>= 120 minutes, >= 3 periods), which
    is longer than the escalation wait plus a period so a page never resolves before its backup page,
    and its window (TimeGenerated) covers the hold plus a period of ingestion delay."""
    f, name, period, _st, dim, window, q = rule
    if dim == "Slot":
        m = SLOT.findall(q)
        assert m, f"{f} {name}: no slot window in {q[:300]}"
        for _col, hold, slot, lag in m:
            assert int(slot) == period, (name, slot, period)
            assert int(hold) >= max(120, 3 * period) and 2 <= int(lag) <= 10, (name, hold, lag)
            assert window >= int(hold) + 60, (name, window, hold)
        assert re.search(r"\| project TimeGenerated, Slot\b", q) or "*) by run_id, Slot" in q or "| project" not in q, name
    else:
        m = HELD.findall(q)
        assert len(m) == 1, f"{f} {name}: {m}"
        hold, lag = map(int, m[0])
        assert hold >= max(120, 3 * period) and 2 <= lag <= 10, (name, hold, lag)
        assert window >= hold + 60, (name, window, hold)
        assert "| extend n = row_number() | extend Key = iff(n <= 250," in q, name       # under Azure's 300 per run
    for col in ("ingestion_time()", "Ingested", "LastIngested"):
        assert not re.search(r"(?<!\w)" + re.escape(col) + r" > ago\((\d+)m\)(?! and bin\()", q), (name, col)


def test_w4_key_is_change_operation_caller_and_target():
    """Recheck of #328 (S-R1) and the coordinator's call on page volume: a delete (or a Logic App
    disable) is keyed by its resource, a write by its resource type; the alert lists every resource."""
    q = next(r[6] for r in RULES if r[1] == "w4-monitoring-changed")
    assert "Change = coalesce(CorrelationId, _ItemId), Operation = toupper(OperationNameValue)" in q
    assert ('Target = iff(Operation endswith "/DELETE" or Operation endswith "/DISABLE/ACTION", _ResourceId, '
            'extract("^(.*)/[^/]+$", 1, Operation))') in q
    assert "by Change, Operation, Caller, Target, _ResourceId" in q and "by Change, Operation, Caller, Target\n" in q
    assert "Resources = make_bag(bag_pack(_ResourceId, n), 50), Rows = sum(n)" in q
    assert 'Key = strcat(Operation, " by ", Caller, " on ", Target, " (", Change, ")")' in q
    q = next(r[6] for r in RULES if r[1] == "page-not-acknowledged")
    assert "by dedup_key" in q and "iff(n <= 250, dedup_key," in q


def test_v2_key_is_the_user_and_the_sorted_country_set():
    """Recheck of #328 (S-R2): a third country while the two-country alert is fired is a new key."""
    q = next(r[6] for r in RULES if r[1] == "v2-vpn-impossible-travel")
    assert 'extend Key = strcat(User, " ", strcat_array(array_sort_asc(Countries), ","))' in q


@pytest.mark.parametrize("rule", [r for r in RULES if r[1] in KEYED], ids=lambda r: r[1])
def test_overflow_key_is_per_period_of_first_seen(rule):
    """Recheck of #328 (S-R3): keys past the cap share one overflow key per period of first_seen, so a
    new item that arrives while an older overflow key is fired still alerts within a period."""
    f, name, period, *_x, q = rule
    assert f'"more than 250 items, first seen from ", tostring(bin(first_seen, {period}m))' in q \
        or f'"more than 250 alerts, first seen from ", tostring(bin(first_seen, {period}m))' in q, name


def test_vpn_v2_and_v3_read_rows_still_coming_in():
    """Review of #328 (M1): V-2 and V-3 read every row ingested lagMinutes ago or earlier, and their
    failure windows start there; no freshness test on the newest row holds an ongoing pattern back."""
    v = {r[1]: r[6] for r in RULES}
    for name in ("v2-vpn-impossible-travel", "v3-vpn-repeated-failures"):
        assert "Ingested <= ago(5m)" in v[name] and "LastIngested" not in v[name]
    assert "TimeGenerated > ago(20m)" in v["v3-vpn-repeated-failures"]          # failure window 15 + lag
    assert "TimeGenerated > ago(35m)" in v["v3-vpn-repeated-failures"]          # spray window 30 + lag
    q = v["v3b-vpn-success-after-failures"]
    assert "FailAt between ((TimeGenerated - 1h) .. TimeGenerated)" in q and "ago(180m)" in q


# ----------------------------------------------------------------------------------- the model

def _slot(x: datetime, period: int) -> datetime:
    epoch = datetime(2026, 1, 1, tzinfo=timezone.utc)
    return epoch + timedelta(minutes=period) * ((x - epoch) // timedelta(minutes=period))


def returned(kind, rows, t, period, hold, lag):
    """The keys one run at time t returns. rows: (key, ingestion time); a row is queryable once ingested."""
    seen = [(k, x) for k, x in rows if x <= t]
    if kind == "slot":
        return {_slot(x, period) for _k, x in seen
                if x > t - timedelta(minutes=hold) and _slot(x, period) + timedelta(minutes=period) <= t - timedelta(minutes=lag)}
    first = {}
    for k, x in seen:
        first[k] = min(first.get(k, x), x)
    return {k for k, f in first.items() if t - timedelta(minutes=hold) < f <= t - timedelta(minutes=lag)}


def azure_stateful(runs, keys_at, resolve_after, log=None):
    """Azure's stateful alert, modelled: a key fires when a run returns it and it is not fired; it
    resolves after resolve_after runs in a row without it. Returns {key: number of Fired}; log gets
    (time, key) for each Fired."""
    state, absent, fired = {}, {}, {}
    for t in runs:
        got = keys_at(t)
        for k in got:
            if not state.get(k):
                fired[k] = fired.get(k, 0) + 1
                if log is not None:
                    log.append((t, k))
                state[k] = True
            absent[k] = 0
        for k in list(state):
            if state[k] and k not in got:
                absent[k] = absent.get(k, 0) + 1
                if absent[k] >= resolve_after:
                    state[k] = False
    return fired


T0 = datetime(2026, 12, 24, 9, 1, 43, tzinfo=timezone.utc)


def _runs(period, scenario):
    """Run times over 30 hours for a scenario of Azure's run timing."""
    runs = [T0 + timedelta(minutes=period * k) for k in range(30 * 60 // period)]
    if scenario == "drift":
        runs = [t + timedelta(seconds=(60 if k % 2 else -60)) for k, t in enumerate(runs)]
    elif scenario == "late":
        runs[5] += timedelta(minutes=10)
    elif scenario == "skip1":
        del runs[5]
    elif scenario == "skip-up-to-tolerance":           # no run for the longest gap the hold covers
        n = 1
        while (n + 1) * period + period + 5 < (240 if period == 60 else 120):
            n += 1
        del runs[5:5 + n]
    elif scenario == "retry":
        runs = sorted(runs + [runs[5] + timedelta(seconds=30), runs[9] + timedelta(seconds=30)])
    elif scenario == "redeploy":                      # the schedule re-anchored at a redeploy
        runs = runs[:6] + [runs[5] + timedelta(minutes=period - 1, seconds=7) + timedelta(minutes=period * k) for k in range(len(runs) - 6)]
    return runs


def _rows(period):
    """Rows over the first 6 hours: one key every 7 minutes, its rows spread over 30 minutes, and rows
    ingested just before and after each slot cut-off."""
    rows = []
    for k in range(50):
        start = T0 + timedelta(minutes=7 * k, seconds=13)
        rows += [(f"k{k}", start + timedelta(minutes=m)) for m in (0, 11, 30)]
    for k in range(20):
        edge = _slot(T0, period) + timedelta(minutes=period * (k + 2))
        rows += [(f"e{k}a", edge - timedelta(seconds=1)), (f"e{k}b", edge)]
    return rows


SCENARIOS = ["even", "drift", "late", "skip1", "skip-up-to-tolerance", "retry", "redeploy"]


@pytest.mark.parametrize("scenario", SCENARIOS)
@pytest.mark.parametrize("period,hold", [(5, 120), (15, 120), (60, 240)])
@pytest.mark.parametrize("resolve_after", [2, 3])
def test_model_no_key_missed_and_none_fired_twice(scenario, period, hold, resolve_after):
    lag = 5
    rows = _rows(period)
    runs = _runs(period, scenario)
    keyed = azure_stateful(runs, lambda t: returned("key", rows, t, period, hold, lag), resolve_after)
    assert set(keyed) == {k for k, _x in rows} and set(keyed.values()) == {1}, (scenario, keyed)
    slots = azure_stateful(runs, lambda t: returned("slot", rows, t, period, hold, lag), resolve_after)
    want = {_slot(x, period) for _k, x in rows}
    assert set(slots) == want and set(slots.values()) == {1}, scenario


def test_model_tolerance_is_the_hold_minus_a_period_and_the_lag():
    """No run for longer than holdMinutes - period - lagMinutes: the keys of that gap are missed. This is
    the tolerance the bicep comments state (about 1.5 hours at 15 minutes)."""
    period, hold, lag = 15, 120, 5
    rows = [("x", T0 + timedelta(minutes=31))]
    gap_ok = [T0, T0 + timedelta(minutes=31 + hold - 1)]
    assert azure_stateful(gap_ok, lambda t: returned("key", rows, t, period, hold, lag), 2) == {"x": 1}
    gap_bad = [T0, T0 + timedelta(minutes=31 + hold + 1)]
    assert azure_stateful(gap_bad, lambda t: returned("key", rows, t, period, hold, lag), 2) == {}
    srows = [("y", _slot(T0, period) + timedelta(minutes=60))]
    s = _slot(T0, period) + timedelta(minutes=60)
    ok = [T0, s + timedelta(minutes=hold - 1)]
    assert azure_stateful(ok, lambda t: returned("slot", srows, t, period, hold, lag), 2) == {s: 1}


def _w4_key(change, op, caller, resource):
    """The W-4 key as the query builds it."""
    op = op.upper()
    target = resource if op.endswith("/DELETE") or op.endswith("/DISABLE/ACTION") else op.rsplit("/", 1)[0]
    return (change, op, caller, target)


def _w4_fired(events):
    period, hold, lag = 15, 120, 5
    rows = [(_w4_key(*e), x) for e, x in events]
    return azure_stateful(_runs(period, "even"), lambda t: returned("key", rows, t, period, hold, lag), 2)


def test_model_w4_deploy_of_20_rules_is_one_page():
    rule_w = "Microsoft.Insights/scheduledQueryRules/write"
    events = [(("c1", rule_w, "deployer", f"/r/rule{i}"), T0 + timedelta(seconds=20 * i)) for i in range(20)]
    assert sum(_w4_fired(events).values()) == 1


def test_model_w4_two_deletes_under_one_change_are_two_pages():
    """S-R1: two DIAGNOSTICSETTINGS/DELETE by one caller under one CorrelationId, 40 minutes apart."""
    d = "Microsoft.Insights/diagnosticSettings/delete"
    events = [(("c1", d, "u", "/r/a"), T0 + timedelta(minutes=3)), (("c1", d, "u", "/r/b"), T0 + timedelta(minutes=43))]
    assert sorted(_w4_fired(events).values()) == [1, 1]


def test_model_w4_new_resource_type_in_the_same_change_pages():
    rule_w = "Microsoft.Insights/scheduledQueryRules/write"
    events = [(("c1", rule_w, "u", "/r/rule1"), T0 + timedelta(minutes=3)),
              (("c1", rule_w, "u", "/r/rule2"), T0 + timedelta(minutes=30)),
              (("c1", "Microsoft.Logic/workflows/write", "u", "/r/la"), T0 + timedelta(minutes=40))]
    fired = _w4_fired(events)
    assert sorted(fired.values()) == [1, 1] and {k[3] for k in fired} == {
        "MICROSOFT.INSIGHTS/SCHEDULEDQUERYRULES", "MICROSOFT.LOGIC/WORKFLOWS"}


def _v2_keys(signins, t, travel_h, lag):
    """V-2 as the rule reads it: per user, the countries of successes in travelHours up to the cut-off;
    two or more countries give the key user plus the sorted country set."""
    by = {}
    for user, country, x in signins:
        if t - timedelta(hours=travel_h) < x <= t - timedelta(minutes=lag):
            by.setdefault(user, set()).add(country)
    return {(u, ",".join(sorted(c))) for u, c in by.items() if len(c) > 1}


def test_model_v2_third_country_alerts_again():
    """S-R2: NL then DE (alert), then RU 70 minutes later while the first alert is still fired: the new
    country set is a new key and alerts."""
    lag, period = 5, 5
    sign = [("al", "NL", T0), ("al", "DE", T0 + timedelta(minutes=20)), ("al", "RU", T0 + timedelta(minutes=90))]
    runs = [T0 + timedelta(minutes=period * k) for k in range(80)]
    log = []
    fired = azure_stateful(runs, lambda t: _v2_keys(sign, t, 2, lag), 3, log)
    assert fired[("al", "DE,NL")] == 1 and fired[("al", "DE,NL,RU")] == 1
    assert set(fired.values()) == {1}            # (DE,RU once NL leaves travelHours: a new set, one alert)
    assert next(t for t, k in log if k == ("al", "DE,NL,RU")) <= T0 + timedelta(minutes=90 + lag + period)


def _capped(rows, t, period, hold, lag, cap, per_period):
    """A keyed rule with the cap: keys oldest first; past the cap one overflow key, per period of
    first_seen (4.0.0-beta.5 recheck) or one for all (before). Returns {returned key: its items}."""
    first = {}
    for k, x in rows:
        if x <= t:
            first[k] = min(first.get(k, x), x)
    held = sorted((f, k) for k, f in first.items() if t - timedelta(minutes=hold) < f <= t - timedelta(minutes=lag))
    out = {}
    for n, (f, k) in enumerate(held, 1):
        key = k if n <= cap else (("over", _slot(f, period)) if per_period else ("over",))
        out.setdefault(key, set()).add(k)
    return out


@pytest.mark.parametrize("per_period", [True, False])
def test_model_overflow_does_not_delay_a_new_item(per_period):
    """S-R3: 300 noise keys, then a real item 30 minutes later. With an overflow key per period the real
    item alerts within a period plus the lag; with one overflow key for all it waited about 1.7 hours."""
    period, hold, lag, cap = 15, 120, 5, 250
    rows = [(f"n{i}", T0 + timedelta(seconds=i)) for i in range(300)] + [("real", T0 + timedelta(minutes=30))]
    runs = _runs(period, "even")
    log = []
    azure_stateful(runs, lambda t: set(_capped(rows, t, period, hold, lag, cap, per_period)), 2, log)
    first_alert = None
    for t, k in log:
        if "real" in _capped(rows, t, period, hold, lag, cap, per_period).get(k, ()):
            first_alert = t
            break
    delay = first_alert - (T0 + timedelta(minutes=30))
    if per_period:
        assert delay <= timedelta(minutes=period + lag + period)
    else:
        assert delay > timedelta(hours=1)
    assert len(set(_capped(rows, runs[10], period, hold, lag, cap, True))) <= 300     # Azure's limit per run


def test_model_the_hold_outlasts_the_escalation_wait():
    """The escalation Logic App cancels the backup page when the page resolves. A key stays returned
    for the hold, so it cannot resolve within the 15-minute wait plus a period."""
    period, hold, lag = 15, 120, 5
    rows = [("p", T0 + timedelta(minutes=3))]
    runs = _runs(period, "even")
    present = [t for t in runs if "p" in returned("key", rows, t, period, hold, lag)]
    assert present and present[-1] - present[0] >= timedelta(minutes=15 + period + 30)


# ----------------------------------------------------------------------------------- KQL lint


OLD_SI4 = ('HarnessResults_CL | where TimeGenerated > ago(2d) and RecordType == "self_improve_status" | summarize '
           'arg_max(TimeGenerated, switch_state, last_run) by repo | where switch_state == "on" | extend last = '
           'todatetime(last_run) | where isnull(last) or last < now() - 8d | project repo, last_run')


def test_lint_catches_the_shipped_si4_query():
    assert any("'last'" in e for e in B.lint(OLD_SI4))


def test_every_alert_rule_query_passes_the_lint():
    """CI fails on a rule query Kusto would refuse to parse in the classes the lint knows (reserved
    word as a column, unclosed string, unknown operator, unbalanced brackets)."""
    for f, name, _p, _st, _d, _w, q in RULES:
        assert B.lint(q) == [], (f, name, B.lint(q))
    si4 = next(r[6] for r in RULES if r[1] == "si4-weekly-run-missed")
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
        assert B.reserved_refs(f"T | extend {w} = 1") == ([] if w == "title" else [w])   # title = parses live
        assert B.reserved_refs(f"T | project x = {w}") == [w]
        assert B.reserved_refs(f"T | extend ['{w}'] = 1") == []
    # keywords the parser accepts as an identifier are not listed (bin, count, id, step, ...)
    for w in ("bin", "count", "id", "step", "order", "range", "nulls", "with", "typeof"):
        assert w not in B.RESERVED_WORDS


# ----------------------------------------------------------------------------------- live plants

# ----------------------------------------------------------------------------------- live plants

def test_live_plants_sit_inside_the_hold():
    """The live runners shadow ingestion_time() with TimeGenerated: a planted event row must be in a slot
    that ended lagMinutes ago and inside the hold, or the rule cannot see it."""
    assert 15 + 5 <= K.FRESH_AGE_MIN < 120 and 120 < K.HELD_OUT_MIN < 180
    assert 15 + 5 <= V.FRESH_AGE_MIN < 120
    text = (LIVE / "rules_kql.py").read_text()
    for plant in ("P-W4b W-4", "C-W4 control: a later row of a key first seen before the hold",
                  "C-N1 control: the backup page of this alert was first sent before the hold"):
        assert plant in text
    vtext = (LIVE / "vpn_kql.py").read_text()
    for plant in ("P-V3-ongoing", "P-V3-burst", "P-V2-ongoing"):
        assert plant in vtext
