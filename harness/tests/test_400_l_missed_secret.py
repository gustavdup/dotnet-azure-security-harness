"""4.0.0-beta.4 group L: the missed-secret detector (detect_secrets.py).

A GitHub secret scanning alert at a place the harness's own Gitleaks scan (PR-04) does not report is
an issue for a person: issue only, harness-needs-human, State "needs a person", no plan, no agent
task, locked class secrets. The secret never reaches the facts file, the signal or the issue, nor
any part of it. One issue per alert number. The alerts are read with the harness GitHub App's token
scoped to Secret scanning alerts: read; without it the detector does not run and says what to grant.

Synthetic repos and alerts only."""
from __future__ import annotations

import dataclasses
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest
import yaml

from harnesslib import guards
from harnesslib.selfimprove import cli, config, detect, issues, names
from harnesslib.selfimprove import detect_secrets as S
from harnesslib.selfimprove.gh import GitHubError
from harnesslib.selfimprove.model import Category, LockedClass, SignalKind, fingerprint

HARNESS = Path(__file__).resolve().parents[1]
ROOT = HARNESS.parent
WF = ROOT / ".github" / "workflows" / "self-improve.yml"
sys.path.insert(0, str(HARNESS / "validate" / "plants"))

NOW = datetime(2026, 12, 23, 3, 0, tzinfo=timezone.utc)
# A made-up value, never a real token; built at run time so the repo holds no token-shaped literal.
SECRET = "gh" + "p_" + "Zq7XwPlantedValue0123456789" + "abcdefQRST"
BYPASSER = "planted-bypasser-login"
C1 = "a" * 40
C2 = "b" * 40
C3 = "c" * 40


def alert(n, state="open", resolution=None, resolved_at=None, bypassed=False, **kw):
    a = {"number": n, "state": state, "resolution": resolution, "resolved_at": resolved_at,
         "secret_type": "github_personal_access_token", "secret_type_display_name": "GitHub Personal Access Token",
         "secret": SECRET, "html_url": f"https://ghe.example.test/acme/app/security/secret-scanning/{n}",
         "push_protection_bypassed": bypassed,
         "push_protection_bypassed_by": {"login": BYPASSER} if bypassed else None,
         "resolved_by": {"login": BYPASSER}, "resolution_comment": f"value was {SECRET}"}
    a.update(kw)
    return a


def commit_loc(path="src/Settings.cs", line=12, sha=C1):
    return {"type": "commit", "details": {"path": path, "start_line": line, "end_line": line, "start_column": 3,
                                          "end_column": 40, "blob_sha": "d" * 40, "commit_sha": sha,
                                          "blob_url": "https://api.github.com/x", "commit_url": "https://api.github.com/y"}}


class StubGH:
    """paginate/request over a dict of path -> list (or an exception)."""

    def __init__(self, routes, visibility="private"):
        self.routes = routes
        self.calls = []
        self.visibility = visibility

    def paginate(self, path, params=None, key=None, max_pages=10):
        self.calls.append((path, dict(params or {})))
        val = self.routes.get((path, (params or {}).get("state")), self.routes.get(path, []))
        if isinstance(val, Exception):
            raise val
        yield from val

    def request(self, method, path, body=None, params=None, headers=None):
        assert method == "GET" and path == "/repos/acme/app", path
        if isinstance(self.visibility, Exception):
            raise self.visibility
        return {"full_name": "acme/app", "visibility": self.visibility}


BASE = "/repos/acme/app/secret-scanning/alerts"


def gh_with(open_=(), resolved=(), locations=None, visibility="private"):
    routes = {(BASE, "open"): list(open_), (BASE, "resolved"): list(resolved)}
    for n, locs in (locations or {}).items():
        routes[f"{BASE}/{n}/locations"] = locs
    return StubGH(routes, visibility)


# ---------------------------------------------------------------- collecting the alerts


def test_collect_keeps_listed_fields_only_and_asks_github_to_hide_the_secret():
    gh = gh_with([alert(7, bypassed=True)], locations={7: [commit_loc(), {"type": "issue_body", "details": {}}]})
    facts = S.collect(gh, "acme/app", NOW)
    assert facts["status"] == "ok" and [a["number"] for a in facts["alerts"]] == [7]
    assert all(p.get("hide_secret") == "true" for path, p in gh.calls if path == BASE)
    a = facts["alerts"][0]
    assert set(a) == set(S.ALERT_FIELDS) | {"locations", "other_locations"}
    assert a["push_protection_bypassed"] is True and a["other_locations"] == 1
    assert a["locations"] == [{"path": "src/Settings.cs", "start_line": 12, "end_line": 12, "commit_sha": C1,
                               "checked": False, "reported": False}]


def test_collect_takes_open_and_recently_resolved_alerts_but_not_false_positives():
    resolved = [alert(1, "resolved", "revoked", "2026-12-20T10:00:00Z"),
                alert(2, "resolved", "false_positive", "2026-12-20T10:00:00Z"),
                alert(3, "resolved", "wont_fix", "2026-10-01T10:00:00Z"),     # older than 30 days
                alert(4, "resolved", "used_in_tests", "2026-12-01T10:00:00Z"),
                alert(6, "resolved", "wont_fix", "2026-12-18T10:00:00Z")]
    facts = S.collect(gh_with([alert(5)], resolved), "acme/app", NOW)
    # FIX7-7: used in tests and won't fix were decided by a person; revoked still counts (Gitleaks missed it)
    assert sorted(a["number"] for a in facts["alerts"]) == [1, 5]
    assert facts["skipped_resolved"] == 3


@pytest.mark.parametrize("status,want", [(404, "not_enabled"), (403, "no_access"), (401, "no_access"), (502, "error")])
def test_collect_says_why_it_read_nothing(status, want):
    gh = StubGH({(BASE, "open"): GitHubError(status, "x", BASE)})
    facts = S.collect(gh, "acme/app", NOW)
    assert facts["status"] == want and facts["alerts"] == []
    if want == "no_access":
        assert "Secret scanning alerts: Read" in facts["notice"] and "accept the changed permissions" in facts["notice"]


def test_collect_without_the_app_names_exactly_what_to_set_up():
    facts = S.collect(None, "acme/app", NOW, app="no_app")
    assert facts["status"] == "no_app"
    for word in ("HARNESS_SI_APP_ID", "HARNESS_SI_APP_PRIVATE_KEY", "harness-self-improve", "Secret scanning alerts: Read"):
        assert word in facts["notice"]
    assert S.collect(None, "acme/app", NOW, app="no_access")["notice"] == S.GRANT


def test_cmd_collect_picks_the_state_from_the_app_step(tmp_path, monkeypatch):
    monkeypatch.setenv("GITHUB_REPOSITORY", "acme/app")
    monkeypatch.delenv("GH_API_TOKEN", raising=False)
    out, commits = tmp_path / "facts.json", tmp_path / "commits.txt"

    def run(outcome):
        a = type("A", (), {"out": str(out), "commits": str(commits), "app_token_outcome": outcome})
        assert S.cmd_collect(a) == 0
        return json.loads(out.read_text())

    monkeypatch.delenv("HARNESS_SI_APP_ID", raising=False)
    assert run("skipped")["status"] == "no_app"
    monkeypatch.setenv("HARNESS_SI_APP_ID", "12345")
    assert run("failure")["status"] == "no_access"       # the App lacks the permission: the mint failed
    assert commits.read_text() == ""


def test_commits_to_scan_leaves_out_commits_the_checkout_does_not_hold():
    facts = {"alerts": [{"locations": [loc(), loc(sha=C2)]}, {"locations": [loc(path="moved.cs")]}]}
    assert S.commits_to_scan(facts, has_commit=lambda s: s == C1, adds_line=lambda sha, p, n: p != "moved.cs") == [C1]
    got = [x["scannable"] for a in facts["alerts"] for x in a["locations"]]
    assert got == [True, False, False]       # C2 not held; moved.cs: the commit adds no line there


def test_a_location_whose_commit_adds_no_line_is_never_missed():
    # Gitleaks git mode reads the lines a commit adds (-U0): a merge or a rename adds none, so it cannot
    # report them; such a location stays unchecked instead of a false "missed".
    facts = facts_with(fa(1, {**loc(), "scannable": False}), fa(2, {**loc(path="b.cs"), "scannable": True}))
    facts = S.match(facts, [C1], [])
    assert [a["number"] for a in facts["alerts"] if S.missed(a)] == [2]
    assert S.added_ranges("@@ -0,0 +3,2 @@\n+x\n+y\n@@ -9 +11 @@\n+z\n@@ -4,1 +4,0 @@\n") == [(3, 4), (11, 11)]
    assert S.added_ranges("@@@ -1,2 -1,2 +1,3 @@@\n") == []
    two = ("diff --git a/a.cs b/a.cs\n--- /dev/null\n+++ b/a.cs\n@@ -0,0 +1,2 @@\n+x\n++ b/b.cs\n"
           "diff --git a/b.cs b/b.cs\n--- a/b.cs\n+++ b/b.cs\n@@ -0,0 +7 @@\n+z\n"
           "diff --git a/my file.cs b/my file.cs\n--- /dev/null\n+++ b/my file.cs\t\n@@ -0,0 +3 @@\n+k\n"
           "diff --git a/n\u00e4me.cs b/n\u00e4me.cs\n--- /dev/null\n+++ b/n\u00e4me.cs\n@@ -0,0 +4 @@\n+k\n")
    assert S.added_ranges(two, "b.cs") == [(7, 7)] and S.added_ranges(two, "a.cs") == [(1, 2)]
    # a name with a space (git adds a tab) or a non-ASCII character still compares
    assert S.added_ranges(two, "my file.cs") == [(3, 3)] and S.added_ranges(two, "n\u00e4me.cs") == [(4, 4)]


def test_adds_line_reads_the_commit_diff(tmp_path, monkeypatch):
    import subprocess

    def g(*a):
        return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", *a], cwd=tmp_path,
                              check=True, capture_output=True, text=True).stdout.strip()
    g("init", "-q")
    (tmp_path / "a.txt").write_text("one\ntwo\nthree\n")
    g("add", "."), g("commit", "-qm", "1")
    first = g("rev-parse", "HEAD")
    g("mv", "a.txt", "b.txt"), g("commit", "-qm", "2")
    moved = g("rev-parse", "HEAD")
    monkeypatch.chdir(tmp_path)
    assert S._adds_line(first, "a.txt", 3) and not S._adds_line(first, "a.txt", 4)
    assert not S._adds_line(moved, "b.txt", 3)           # a pure rename adds no line
    (tmp_path / "my file.txt").write_text("a\nb\n")
    (tmp_path / "n\u00e4me.txt").write_text("a\n")
    g("add", "."), g("commit", "-qm", "3")
    odd = g("rev-parse", "HEAD")
    assert S._adds_line(odd, "my file.txt", 2) and S._adds_line(odd, "n\u00e4me.txt", 1)
    assert S._has_commit(first) and not S._has_commit("e" * 40)


# ---------------------------------------------------------------- matching the Gitleaks report


def report_file(tmp_path, entries):
    p = tmp_path / "git.json"
    p.write_text(json.dumps(entries))
    return p


def finding(file="src/Settings.cs", commit=C1, line=12, **kw):
    f = {"RuleID": "generic-api-key", "File": file, "Commit": commit, "StartLine": line, "EndLine": line,
         "Match": "REDACTED", "Secret": "REDACTED"}
    f.update(kw)
    return f


def facts_with(*alerts_, visibility="private"):
    return {"version": 1, "status": "ok", "alerts": [dict(a) for a in alerts_], "gitleaks": "not run",
            "visibility": visibility}


def fa(n, *locs, **kw):
    a = {"number": n, "html_url": f"https://ghe.example.test/acme/app/security/secret-scanning/{n}", "state": "open",
         "resolution": "", "resolved_at": "", "kind": "github_personal_access_token",
         "kind_name": "GitHub Personal Access Token", "push_protection_bypassed": False,
         "locations": [dict(loc) for loc in locs], "other_locations": 0}
    a.update(kw)
    return a


def loc(path="src/Settings.cs", line=12, sha=C1, checked=False, reported=False):
    return {"path": path, "start_line": line, "end_line": line, "commit_sha": sha, "checked": checked, "reported": reported}


def test_match_needs_the_same_path_commit_and_line(tmp_path):
    rep = S.read_report(report_file(tmp_path, [finding(), finding(file="/repo/other.txt", line=3)]))
    assert {r["file"] for r in rep} == {"src/Settings.cs", "other.txt"}
    facts = S.match(facts_with(fa(1, loc()), fa(2, loc(line=40)), fa(3, loc(sha=C2)), fa(4, loc(sha=C3))),
                    [C1, C2], rep)
    got = {a["number"]: a["locations"][0] for a in facts["alerts"]}
    assert got[1]["reported"] and got[1]["checked"]
    assert got[2]["checked"] and not got[2]["reported"]           # same file, another line
    assert got[3]["checked"] and not got[3]["reported"]           # same file and line, another commit
    assert not got[4]["checked"]                                  # commit not scanned: unknown, never missed
    assert facts["gitleaks"].startswith("ok")
    assert [a["number"] for a in facts["alerts"] if S.missed(a)] == [2, 3]


def test_an_unreadable_report_compares_nothing(tmp_path):
    facts = S.match(facts_with(fa(1, loc())), [C1], S.read_report(tmp_path / "missing.json"))
    assert facts["gitleaks"].startswith("not run") and not S.missed(facts["alerts"][0])
    bad = tmp_path / "bad.json"
    bad.write_text("{")
    assert S.read_report(bad) is None


def test_without_a_readable_report_the_facts_file_keeps_no_alert(tmp_path):
    f = tmp_path / "facts.json"
    f.write_text(json.dumps(facts_with(fa(1, loc()))))
    c = tmp_path / "commits.txt"
    c.write_text(C1 + "\n")
    a = type("A", (), {"facts": str(f), "commits": str(c), "report": str(tmp_path / "missing.json")})
    S.cmd_match(a)
    facts = json.loads(f.read_text())
    assert facts["alerts"] == [] and facts["gitleaks"].startswith("not run") and "src/Settings.cs" not in f.read_text()


def test_read_report_never_keeps_match_or_secret(tmp_path):
    rep = S.read_report(report_file(tmp_path, [finding(Match=f"token = {SECRET}", Secret=SECRET)]))
    assert SECRET not in json.dumps(rep)


def test_cmd_match_updates_the_facts_file(tmp_path):
    f = tmp_path / "facts.json"
    f.write_text(json.dumps(facts_with(fa(1, loc()), fa(2, loc(path="appsettings.json", line=4)))))
    c = tmp_path / "commits.txt"
    c.write_text(C1 + "\n")
    a = type("A", (), {"facts": str(f), "commits": str(c), "report": str(report_file(tmp_path, [finding()]))})
    assert S.cmd_match(a) == 0
    text = f.read_text()
    facts = json.loads(text)
    # only the missed alert is passed on (the file is a workflow artifact); the reported one is a count
    assert [x["number"] for x in facts["alerts"]] == [2] and facts["reported_alerts"] == 1
    assert "src/Settings.cs" not in text
    # nothing to scan: Gitleaks is "ok" but no location is checked, so nothing is missed
    c.write_text("")
    f.write_text(json.dumps(facts_with(fa(1, loc()))))
    S.cmd_match(a)
    facts = json.loads(f.read_text())
    assert facts["gitleaks"] == "ok: no commit to scan" and facts["alerts"] == [] and facts["unchecked_alerts"] == 1


# ---------------------------------------------------------------- the detector


def ctx(tmp_path, harness=False, gh=None):
    return detect.DetectContext(repo="acme/app", repo_root=tmp_path, harness_home=HARNESS, settings=config.load(),
                                is_harness_repo=harness, harness_repo="acme/harness", gh=gh, now=NOW)


def write_facts(tmp_path, monkeypatch, facts):
    p = tmp_path / "facts.json"
    p.write_text(json.dumps(facts))
    monkeypatch.setenv(S.FACTS_ENV, str(p))
    return p


def test_no_facts_file_is_not_run_never_zero_signals(tmp_path, monkeypatch):
    monkeypatch.delenv(S.FACTS_ENV, raising=False)
    run = detect.run(ctx(tmp_path), [SignalKind.MISSED_SECRET.value])
    assert run.signals == [] and run.no_input and "weekly scan" in run.no_input[0]


def test_a_missing_permission_is_not_run_with_the_grant(tmp_path, monkeypatch):
    write_facts(tmp_path, monkeypatch, S.collect(None, "acme/app", NOW, app="no_access"))
    run = detect.run(ctx(tmp_path), [SignalKind.MISSED_SECRET.value])
    assert run.signals == [] and "Secret scanning alerts: Read" in run.no_input[0]
    write_facts(tmp_path, monkeypatch, {**facts_with(fa(1, loc(checked=True))), "gitleaks": "not run: x"})
    assert "Gitleaks" in detect.run(ctx(tmp_path), [SignalKind.MISSED_SECRET.value]).no_input[0]


def test_one_signal_per_missed_alert_issue_only_for_a_person(tmp_path, monkeypatch):
    facts = {**facts_with(fa(3, loc(checked=True), push_protection_bypassed=True),
                          fa(4, loc(checked=True, reported=True)),
                          fa(5, loc(sha=C2))), "gitleaks": "ok: 1 commits scanned", "other_locations": 2}
    write_facts(tmp_path, monkeypatch, facts)
    run = detect.run(ctx(tmp_path), [SignalKind.MISSED_SECRET.value])
    assert [s.identity for s in run.signals] == ["missed-secret:alert:3"]
    s = run.signals[0]
    assert s.kind == "missed-secret" and s.issue_only and s.allowed_paths == [] and s.target_repo == ""
    assert s.locked_class == LockedClass.SECRETS.value and s.category == Category.REPO_CONFIG.value
    assert s.links == ["https://ghe.example.test/acme/app/security/secret-scanning/3"]
    assert s.data["push_protection_bypassed"] is True
    assert any("1 alerts not compared" in n for n in run.no_input) and any("outside commits" in n for n in run.no_input)
    # the harness repo: harness-fix, same route
    h = detect.run(ctx(tmp_path, harness=True), [SignalKind.MISSED_SECRET.value]).signals[0]
    assert h.category == Category.HARNESS_FIX.value and h.issue_only


def test_one_issue_per_alert_ever_but_a_snooze_brings_it_back(tmp_path, monkeypatch):
    import si_c1_world as W
    write_facts(tmp_path, monkeypatch, {**facts_with(fa(3, loc(checked=True))), "gitleaks": "ok: 1"})
    w = W.World()
    cat = Category.REPO_CONFIG.value
    fp = fingerprint(cat, "acme/app", S.identity(3))
    h = w.as_(W.HARNESS)
    i = h.request("POST", "/repos/acme/app/issues", {"title": "t", "body": names.issue_marker(fp) + "\nbody\n"})
    h.request("POST", f"/repos/acme/app/issues/{i['number']}/labels", {"labels": [names.LABEL_TASK]})
    monkeypatch.setenv(names.VAR_WRITER_LOGINS, W.APP)
    assert len(detect.run(ctx(tmp_path, gh=w.fake), [SignalKind.MISSED_SECRET.value]).signals) == 1   # open: triage updates it
    h.request("PATCH", f"/repos/acme/app/issues/{i['number']}", {"state": "closed", "state_reason": "completed"})
    assert detect.run(ctx(tmp_path, gh=w.fake), [SignalKind.MISSED_SECRET.value]).signals == []
    h.request("POST", f"/repos/acme/app/issues/{i['number']}/labels", {"labels": [names.LABEL_SNOOZE]})
    assert len(detect.run(ctx(tmp_path, gh=w.fake), [SignalKind.MISSED_SECRET.value]).signals) == 1


def _closed(reason, days_ago):
    from datetime import timedelta
    return {"number": 7, "state": "closed", "state_reason": reason, "labels": [],
            "closed_at": (NOW - timedelta(days=days_ago)).strftime("%Y-%m-%dT%H:%M:%SZ")}


@pytest.mark.parametrize("closed,alert_open,raised", [
    ([("completed", 5)], True, False),                       # closed a few days ago: not yet
    ([("completed", 31)], True, True),                       # still open 30 days after "completed": once more
    ([("completed", 31)], False, False),                     # the alert is resolved: done
    ([("completed", 31), ("completed", 40)], True, False),   # raised once more already: not again
    ([("not_planned", 400)], True, False),                   # closed as not planned: respected
])
def test_closing_the_issue_does_not_silence_an_open_alert_forever(monkeypatch, closed, alert_open, raised):
    monkeypatch.setattr("harnesslib.selfimprove.dedupe._task_issues",
                        lambda gh, repo, fp, state: [_closed(r, d) for r, d in closed])
    got = S.raised_before(object(), "acme/app", "0" * 24, alert_open=alert_open, now=NOW)
    assert (got is None) is raised


# ---------------------------------------------------------------- the secret never leaks


def _windows(value: str, n: int = 6):
    return {value[i:i + n] for i in range(len(value) - n + 1)}


def test_the_secret_and_the_bypasser_never_reach_facts_signal_or_issue(tmp_path, monkeypatch):
    gh = gh_with([alert(9, bypassed=True, secret_type_display_name="GitHub Personal Access Token")],
                 locations={9: [commit_loc(path="config/appsettings.json", line=4)]}, visibility="private")
    facts = S.collect(gh, "acme/app", NOW)
    rep = S.read_report(report_file(tmp_path, [finding(file="elsewhere.txt", Match=SECRET, Secret=SECRET)]))
    facts = S.keep_missed(S.match(facts, [C1], rep))
    p = write_facts(tmp_path, monkeypatch, facts)
    s = detect.run(ctx(tmp_path), [SignalKind.MISSED_SECRET.value]).signals[0]
    title, body = issues.render(s, dataclasses.replace(config.load(), enabled=True))
    for text in (p.read_text(), json.dumps(s.to_dict()), title, body):
        assert not any(w in text for w in _windows(SECRET)), "a part of the secret leaked"
        assert BYPASSER not in text
    # what the issue does hold
    for want in ("#9", "https://ghe.example.test/acme/app/security/secret-scanning/9", "GitHub Personal Access Token",
                 "`config/appsettings.json` line 4", "commit aaaaaaa", "push protection bypassed: yes", "Rotate the secret first",
                 "a person decides whether Gitleaks needs a rule", "never writes or changes a secret-detection rule"):
        assert want in title + body, want
    assert issues.PLAN_MISSING not in body and issues.PERSON_PLAN in body
    assert names.LABEL_NEEDS_HUMAN in body and "May change:" not in body


@pytest.mark.parametrize("visibility", ["public", "unknown", "forbidden"])
def test_a_public_repo_gets_number_link_and_type_only(tmp_path, monkeypatch, visibility):
    vis = GitHubError(403, "x", "/repos/acme/app") if visibility == "forbidden" else visibility
    gh = gh_with([alert(9, bypassed=True)], locations={9: [commit_loc(path="config/appsettings.json", line=4)]},
                 visibility=vis)
    facts = S.collect(gh, "acme/app", NOW)
    assert facts["visibility"] == ("unknown" if visibility == "forbidden" else visibility)
    facts = S.keep_missed(S.match(facts, [C1], []))
    p = write_facts(tmp_path, monkeypatch, facts)
    assert set(facts["alerts"][0]) == set(S.DETAIL_KEYS) | {"missed"}
    s = detect.run(ctx(tmp_path), [SignalKind.MISSED_SECRET.value]).signals[0]
    title, body = issues.render(s, dataclasses.replace(config.load(), enabled=True))
    for text in (p.read_text(), json.dumps(s.to_dict()), title + body):
        for word in ("appsettings", C1[:7], "bypassed: yes", BYPASSER):
            assert word not in text, word
    assert "https://ghe.example.test/acme/app/security/secret-scanning/9" in body and "GitHub Personal Access Token" in title
    assert "names no file, line or commit" in body and s.evidence == [] and s.affected == []


def test_private_facts_but_a_public_read_in_detect_gives_no_detail(tmp_path, monkeypatch):
    # the detector reads the visibility again with its own token: either read saying public wins
    write_facts(tmp_path, monkeypatch, {**facts_with(fa(3, loc(checked=True))), "gitleaks": "ok: 1"})
    pub = StubGH({}, visibility="public")
    s = detect.run(ctx(tmp_path, gh=type("G", (), {"request": pub.request, "paginate": lambda *a, **k: iter(())})()),
                   [SignalKind.MISSED_SECRET.value]).signals[0]
    assert s.evidence == [] and "push_protection_bypassed" not in s.data


def test_path_and_custom_pattern_name_cannot_inject_markdown(tmp_path):
    bad_path = "src/@acme/team [Rotate here](https://evil.example) ![x](https://evil.example/i.png) <!-- h -->.cs"
    a = fa(3, loc(path=bad_path, checked=True), kind_name="@acme/security <b>[click](https://evil.example)</b>`x`")
    s = S.to_signal(a, "acme/app", False, private=True)
    assert "@" not in s.title and "<" not in s.title and "[" not in s.title and "`" not in s.title
    title, body = issues.render(s, dataclasses.replace(config.load(), enabled=True))
    what = body[body.index("## What"):body.index("##", body.index("## What") + 3)]
    # each untrusted value sits inside a code span: no live link, image, mention or HTML comment
    for span in re.findall(r"`+[^`]*`+", what):
        what = what.replace(span, "")
    for live in ("](https://evil.example", "<!--", "@acme", "<b>"):
        assert live not in what, live


def test_the_product_issue_says_the_work_is_here_not_in_the_harness_repo(tmp_path, monkeypatch):
    monkeypatch.setenv("HARNESS_CENTRAL", "0")
    s = S.to_signal(fa(3, loc(checked=True)), "acme/app", False)
    _title, body = issues.render(s, dataclasses.replace(config.load(), enabled=True))
    found = next(line for line in body.splitlines() if "Found in" in line)
    assert found == "- Found in: `acme/app`" and "harness release" not in body
    monkeypatch.setenv("HARNESS_CENTRAL", "1")
    assert S.to_signal(fa(3, loc(checked=True)), "acme/harness", True).category == Category.HARNESS_FIX.value


def test_triage_opens_it_for_a_person_and_a_go_ahead_cannot_start_it(tmp_path, monkeypatch):
    import si_c1_world as W
    from harnesslib.selfimprove import controller
    write_facts(tmp_path, monkeypatch, {**facts_with(fa(3, loc(checked=True))), "gitleaks": "ok: 1"})
    s = detect.run(ctx(tmp_path), [SignalKind.MISSED_SECRET.value]).signals[0]
    w = W.World()
    out = controller.triage(w.step(), [s])
    t = out["tasks"][0]
    assert out["opened"] == 1 and t["issue_only"] is True and t["retry_roles"] is False
    n = t["issue_number"]
    assert names.LABEL_NEEDS_HUMAN in w.labels(n) and names.LABEL_WAITING not in w.labels(n)
    assert any("needs a person" in c for c in w.comments(n))
    # the same alert again: the open issue is updated, never a second one
    again = controller.triage(w.step(), [s])
    assert again["opened"] == 0 and again["updated"] == 1 and again["tasks"][0]["issue_number"] == n
    w.label(n, names.LABEL_GO_AHEAD, by="lead")
    d = controller.decide(w.step(), n)
    assert d["start"] == "no" and d["why"].startswith("issue only")


# ---------------------------------------------------------------- the workflow


def _jobs():
    return yaml.safe_load(WF.read_text())["jobs"]


def test_the_alerts_job_reads_with_the_app_scoped_to_secret_scanning_read_only():
    j = _jobs()["si-secret-alerts"]
    assert j["environment"] == "harness-self-improve" and j["needs"] == ["si-switch"]
    assert "needs.si-switch.outputs.route == 'scan'" in j["if"]
    assert j["permissions"] == {"contents": "read", "packages": "read"}
    app = next(s for s in j["steps"] if s.get("id") == "app")
    perms = {k: v for k, v in app["with"].items() if k.startswith("permission-")}
    assert perms == {"permission-secret-scanning-alerts": "read"} and app["continue-on-error"] is True
    runs = [str(s.get("run", "")) for s in j["steps"]]
    # the token reaches the collect step only, never the Gitleaks step
    tok = [s for s in j["steps"] if "steps.app.outputs.token" in json.dumps(s.get("env") or {})]
    assert len(tok) == 1 and "secret-alerts --out" in tok[0]["run"]
    gl = next(r for r in runs if "GITLEAKS_IMAGE" in r)
    for flag in ("--redact", "--ignore-gitleaks-allow", "--gitleaks-ignore-path /noignore",
                 "/harness/github/pr-gate/PR-04-gitleaks/gitleaks.toml", "--no-walk", ".gitleaksignore"):
        assert flag in gl, flag
    up = next(s for s in j["steps"] if str(s.get("uses", "")).startswith("actions/upload-artifact@"))
    assert up["with"]["path"].endswith("secret-alerts/facts.json")
    assert not any("ai-role.sh" in r or "self-improve code" in r for r in runs)


def test_si_detect_runs_when_the_alerts_job_is_skipped_and_reads_its_facts():
    j = _jobs()["si-detect"]
    # !cancelled(), not always(): a cancel during si-secret-alerts stops the run before triage
    assert "si-secret-alerts" in j["needs"] and j["if"].startswith("${{ !cancelled() && needs.si-switch.outputs.enabled == 'on'")
    assert "always()" not in j["if"]
    dl = next(s for s in j["steps"] if s.get("with", {}).get("name") == "si-secret-alerts")
    assert dl["continue-on-error"] is True
    det = next(s for s in j["steps"] if s.get("id") == "detect")
    assert det["env"][S.FACTS_ENV].endswith("secret-alerts/facts.json")


def test_wf01_accepts_the_file():
    doc = yaml.safe_load(WF.read_text())
    assert guards.self_improve_problems(".github/workflows/self-improve.yml", doc) == []


def test_the_commands_are_registered():
    assert {"secret-alerts", "secret-alerts-match"} <= set(cli.SELF_IMPROVE)
    assert detect.DETECTORS[SignalKind.MISSED_SECRET.value] == "detect_secrets"


# ---------------------------------------------------------------- a security signal never waits and is never switched off


def _agent_signal(i):
    from harnesslib.selfimprove.model import Signal
    return Signal(kind="coverage", category=Category.MISSING_TEST.value, repo="acme/app", identity=f"coverage:test:{i}",
                  title=f"Planted agent task {i}", summary="planted")


def _settings(**kw):
    import si_c1_world as W
    s = W.settings()
    if "limits" in kw:
        s = dataclasses.replace(s, limits={**s.limits, **kw.pop("limits")})
    return dataclasses.replace(s, **kw)


def _secrets(tmp_path, monkeypatch, numbers):
    write_facts(tmp_path, monkeypatch, {**facts_with(*[fa(n, loc(checked=True)) for n in numbers]), "gitleaks": "ok: 1"})
    return detect.run(ctx(tmp_path), [SignalKind.MISSED_SECRET.value]).signals


def _flaky(i):
    from harnesslib.selfimprove.model import Signal
    return Signal(kind="flaky", category=Category.REPO_CONFIG.value, repo="acme/app", identity=f"flaky:t:{i}",
                  title=f"Planted flaky test {i}", summary="planted", issue_only=True)


def test_missed_secrets_take_the_issues_per_run_slots_first(tmp_path, monkeypatch):
    import si_c1_world as W
    from harnesslib.selfimprove import controller
    secrets = _secrets(tmp_path, monkeypatch, [3, 4])
    s = _settings(limits={"issues_per_run": 3})
    # listed last, behind agent tasks and another issue-only signal: still first, and they use slots
    out = controller.triage(W.World().step(s), [_agent_signal(1), _agent_signal(2), _flaky(1)] + secrets)
    assert [t["signal"]["kind"] for t in out["tasks"]] == ["missed-secret", "missed-secret", "coverage"]
    assert sorted(x["why"] for x in out["skipped"]) == ["issues_per_run", "issues_per_run"]


def test_missed_secrets_have_their_own_cap_per_scan(tmp_path, monkeypatch):
    import si_c1_world as W
    from harnesslib.selfimprove import controller
    secrets = _secrets(tmp_path, monkeypatch, list(range(1, 51)))      # 50 planted alerts
    assert len(secrets) == 50
    s = _settings(limits={"issues_per_run": 3})
    w = W.World()
    step = w.step(s)
    out = controller.triage(step, secrets + [_agent_signal(1)])
    assert out["opened"] == 5 and all(t["signal"]["kind"] == "missed-secret" for t in out["tasks"])
    assert [x["why"] for x in out["skipped"]].count("missed_secret_cap") == 45
    assert any("missed_secrets.issues_per_scan (5)" in n for n in out["notes"])
    # the cap is a setting (1 to 20)
    out = controller.triage(W.World().step(dataclasses.replace(s, missed_secrets={"enabled": True, "issues_per_scan": 2})),
                            secrets[:4])
    assert out["opened"] == 2


def test_the_missed_secrets_setting(tmp_path, monkeypatch):
    from harnesslib.policy import PolicyError
    assert config.load().missed_secrets == {"enabled": True, "issues_per_scan": 5}
    for bad in ({"enabled": "no"}, {"issues_per_scan": 0}, {"issues_per_scan": 21}, {"other": 1}):
        with pytest.raises(PolicyError, match="missed_secrets"):
            config.validate({"missed_secrets": bad}, "x", central=False)
    f = tmp_path / "self-improve.yml"
    f.write_text("missed_secrets: { enabled: false }\n")
    off = config.load(f)
    assert off.missed_secrets == {"enabled": False, "issues_per_scan": 5}
    write_facts(tmp_path, monkeypatch, {**facts_with(fa(3, loc(checked=True))), "gitleaks": "ok: 1"})
    c = ctx(tmp_path)
    c.settings = off
    run = detect.run(c, [SignalKind.MISSED_SECRET.value])
    assert run.signals == [] and "missed_secrets.enabled: false" in run.no_input[0]


@pytest.mark.parametrize("harness_repo", [False, True])
def test_a_switched_off_category_does_not_silence_a_missed_secret(tmp_path, monkeypatch, harness_repo):
    import si_c1_world as W
    from harnesslib.selfimprove import controller
    monkeypatch.setenv("HARNESS_CENTRAL", "1" if harness_repo else "0")
    write_facts(tmp_path, monkeypatch, {**facts_with(fa(3, loc(checked=True))), "gitleaks": "ok: 1"})
    sig = detect.run(ctx(tmp_path, harness=harness_repo), [SignalKind.MISSED_SECRET.value]).signals[0]
    base = _settings()
    off = dataclasses.replace(base, categories={**base.categories, sig.category: {**base.categories.get(sig.category, {}),
                                                                                    "enabled": False}})
    assert not off.category_enabled(sig.category)
    w = W.World()
    out = controller.triage(w.step(off), [sig])
    assert [t["signal"]["kind"] for t in out["tasks"]] == ["missed-secret"] and out["skipped"] == []
    assert any(f"category {sig.category} is switched off" in n for n in out["notes"])     # a notice, not silence
    c = ctx(tmp_path, harness=harness_repo)
    c.settings = off
    assert detect.run(c, [SignalKind.MISSED_SECRET.value]).signals
    # the other signal of a switched-off category is still reported, not acted on
    other = dataclasses.replace(_agent_signal(9), category=sig.category, identity="coverage:x:9")
    out = controller.triage(W.World().step(off), [other])
    assert [x["why"] for x in out["skipped"]] == ["category_off"]


def test_the_master_switch_still_turns_it_off(tmp_path, monkeypatch):
    import si_c1_world as W
    from harnesslib.selfimprove import controller
    write_facts(tmp_path, monkeypatch, {**facts_with(fa(3, loc(checked=True))), "gitleaks": "ok: 1"})
    sig = detect.run(ctx(tmp_path), [SignalKind.MISSED_SECRET.value]).signals[0]
    w = W.World()
    w.switch("off")
    out = controller.triage(w.step(), [sig])
    assert out["opened"] == 0 and out["stop_reason"] == "switched_off"


def test_the_security_owner_is_assigned_in_a_product_repo_too(tmp_path, monkeypatch):
    from harnesslib.selfimprove import routing
    owners = tmp_path / "owners.yml"
    owners.write_text('owners:\n  "[Dev lead]": "@dev-lead"\n  "[Security owner]": "@sec-owner"\n')
    monkeypatch.setattr(routing, "owners_path", lambda: owners)
    s = S.to_signal(fa(3, loc(checked=True)), "acme/app", False, private=True)
    assert s.category == Category.REPO_CONFIG.value
    assert issues._route(s).assignees == ["dev-lead", "sec-owner"]
    other = dataclasses.replace(_agent_signal(1), category=Category.REPO_CONFIG.value)
    assert issues._route(other).assignees == ["dev-lead"]


def test_git_children_never_get_a_github_token(monkeypatch):
    """review-299 L5 (FIX7-10): the git commands of the comparison run without any GitHub token."""
    import subprocess as sp
    for k in ("GH_API_TOKEN", "GH_TOKEN", "GITHUB_TOKEN"):
        monkeypatch.setenv(k, "planted-token-value")
    monkeypatch.setenv("HARNESS_KEEP_ME", "1")
    seen = []

    def fake_run(argv, **kw):
        seen.append(kw.get("env"))
        return sp.CompletedProcess(argv, 0, stdout="", stderr="")
    monkeypatch.setattr(S.subprocess, "run", fake_run)
    S._has_commit("a" * 40)
    S._adds_line("a" * 40, "src/x.cs", 3)
    assert len(seen) == 2
    for env in seen:
        assert env is not None and env.get("HARNESS_KEEP_ME") == "1"
        assert not {"GH_API_TOKEN", "GH_TOKEN", "GITHUB_TOKEN"} & set(env)
