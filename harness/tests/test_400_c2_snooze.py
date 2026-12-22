"""4.0.0 group C2 (Addendum A1): snooze and dismiss a suggestion. Writers only; bots and agents
never; the length and the reason only from the sender's own comments; locked classes snooze only,
at most 30 days; a snoozed gap is not raised until its date, then the same issue reopens; a
dismissed fingerprint is never raised again, a new one is. Offline, synthetic repos only."""
from __future__ import annotations

import dataclasses
import json
import os
import subprocess
import sys
from datetime import date
from pathlib import Path

from harnesslib.selfimprove import config, issues, names, snooze
from harnesslib.selfimprove.model import Signal

HARNESS = Path(__file__).resolve().parents[1]
LIB = HARNESS / "lib"
sys.path.insert(0, str(HARNESS / "validate" / "plants" / "fakegh"))
import fakeapi  # noqa: E402

REPO = "acme/app"
TODAY = date(2026, 12, 22)     # the fake clock's day


def settings():
    return dataclasses.replace(config.load(), enabled=True)


def signal(**kw):
    d = dict(kind="coverage", category="repo-config", repo=REPO, identity="coverage:infrastructure:terraform:iac-scan",
             title="Terraform files outside the infrastructure scan")
    d.update(kw)
    return Signal(**d)


def setup(locked=""):
    g = fakeapi.FakeGitHub.empty(REPO)
    r = g.repo(REPO)
    r["collaborators"].update({"alice": "write", "rita": "read", "ada": "admin", "agent-user": "write",
                               "copilot-swe-agent[bot]": "write"})
    s = signal(locked_class=locked)
    n = issues.open_or_update(g, REPO, s, settings())
    return g, s, n


def comment(g, login, n, text):
    g.as_actor(login).request("POST", f"/repos/{REPO}/issues/{n}/comments", {"body": text})
    return {"action": "created", "comment": {"body": text, "user": g.user(login)}, "sender": g.user(login),
            "issue": {"number": n}}


def labeled(g, login, n, label):
    g.as_actor(login).request("POST", f"/repos/{REPO}/issues/{n}/labels", {"labels": [label]})
    return {"action": "labeled", "label": {"name": label}, "sender": g.user(login), "issue": {"number": n}}


def test_writer_snooze_comment_closes_and_holds_until_the_date_then_the_same_issue_reopens():
    g, s, n = setup()
    assert snooze.apply(g, REPO, n, comment(g, "alice", n, "/snooze 10d")) == 0
    i = g.repo(REPO)["issues"][str(n)]
    assert i["state"] == "closed" and i["state_reason"] == "not_planned" and names.LABEL_SNOOZE in i["labels"]
    f = issues.status_fields(g, REPO, n)
    assert f["Snoozed until"].startswith("2027-01-01") and "alice" in f["Snoozed until"]
    assert snooze.suppressed(g, REPO, s.fingerprint, "", None, date(2026, 12, 31)) == "snoozed"
    assert snooze.suppressed(g, REPO, s.fingerprint, "", None, date(2027, 1, 1)) == ""
    # Still snoozed: open_or_update changes nothing.
    assert issues.open_or_update(g, REPO, s, settings()) == n and i["state"] == "closed"
    g.state["_now"] = "2027-01-02T00:00:00Z"
    assert issues.open_or_update(g, REPO, s, settings()) == n
    i = g.repo(REPO)["issues"][str(n)]
    assert i["state"] == "open" and names.LABEL_SNOOZE not in i["labels"] and len(g.repo(REPO)["issues"]) == 1
    assert "Snoozed until" not in issues.status_fields(g, REPO, n)


def test_label_alone_snoozes_for_the_default_and_the_maximum_holds():
    g, s, n = setup()
    snooze.apply(g, REPO, n, labeled(g, "alice", n, names.LABEL_SNOOZE))
    assert issues.status_fields(g, REPO, n)["Snoozed until"].startswith("2027-01-21")
    g, s, n = setup()
    snooze.apply(g, REPO, n, comment(g, "alice", n, "/snooze 400d"))
    assert issues.status_fields(g, REPO, n)["Snoozed until"].startswith("2027-06-20")    # 180 days


def test_length_comes_only_from_the_senders_own_comments():
    g, s, n = setup()
    comment(g, "ada", n, "/snooze 180d")          # someone else's command
    snooze.apply(g, REPO, n, labeled(g, "alice", n, names.LABEL_SNOOZE))
    assert issues.status_fields(g, REPO, n)["Snoozed until"].startswith("2027-01-21")
    # A /snooze line in the issue body counts for nothing.
    g, s, n = setup()
    body = g.repo(REPO)["issues"][str(n)]["body"]
    g.repo(REPO)["issues"][str(n)]["body"] = body + "\n/snooze 180d"
    snooze.apply(g, REPO, n, labeled(g, "alice", n, names.LABEL_SNOOZE))
    assert issues.status_fields(g, REPO, n)["Snoozed until"].startswith("2027-01-21")


def test_bots_agents_and_non_writers_cannot_snooze_or_dismiss(monkeypatch, tmp_path):
    events = tmp_path / "e.jsonl"
    monkeypatch.setenv("HARNESS_SI_EVENTS", str(events))
    for who, env in (("copilot-swe-agent[bot]", {}), ("rita", {}), ("agent-user", {names.VAR_AGENT_LOGINS: "agent-user"}),
                     ("stranger", {})):
        g, s, n = setup()
        assert snooze.apply(g, REPO, n, labeled(g, who, n, names.LABEL_SNOOZE), env=env) == 1, who
        i = g.repo(REPO)["issues"][str(n)]
        assert i["state"] == "open" and names.LABEL_SNOOZE not in i["labels"], who
        assert snooze.suppressed(g, REPO, s.fingerprint, "", None, TODAY) == ""
        g, s, n = setup()
        assert snooze.apply(g, REPO, n, comment(g, who, n, "/wontfix not needed here"), env=env) == 1, who
        assert g.repo(REPO)["issues"][str(n)]["state"] == "open"
    rows = [json.loads(x) for x in events.read_text().splitlines()]
    assert {r["stage"] for r in rows if r.get("outcome") == "refused"} == {"misuse"}


def test_locked_class_snooze_capped_at_30_and_never_dismissed(tmp_path):
    g, s, n = setup(locked="workflow-hardening")
    snooze.apply(g, REPO, n, comment(g, "alice", n, "/snooze 90d"))
    assert issues.status_fields(g, REPO, n)["Snoozed until"].startswith("2027-01-21")
    g, s, n = setup(locked="secrets")
    assert snooze.apply(g, REPO, n, comment(g, "alice", n, "/wontfix we accept it")) == 1
    assert g.repo(REPO)["issues"][str(n)]["state"] == "open"
    g, s, n = setup(locked="build")
    comment(g, "alice", n, "/wontfix we accept it")
    assert snooze.apply(g, REPO, n, labeled(g, "alice", n, names.LABEL_WONTFIX)) == 1
    assert names.LABEL_WONTFIX not in g.repo(REPO)["issues"][str(n)]["labels"]
    # Even listed in the ignores file, a locked class is never dismissed.
    p = tmp_path / names.IGNORES_FILE
    p.write_text(f"version: 1\ndismissed:\n  - {{fingerprint: {s.fingerprint}, reason: r, by: alice, date: 2026-12-22}}\n")
    ign = config.load_ignores(p, TODAY)
    assert snooze.suppressed(g, REPO, s.fingerprint, "build", ign, TODAY) == ""


def test_locked_cap_holds_even_when_the_issue_text_lost_the_class():
    g, s, n = setup()
    snooze.apply(g, REPO, n, comment(g, "alice", n, "/snooze 90d"))
    assert snooze.suppressed(g, REPO, s.fingerprint, "", None, date(2027, 2, 1)) == "snoozed"
    assert snooze.suppressed(g, REPO, s.fingerprint, "secrets", None, date(2027, 2, 1)) == ""


def test_dismiss_needs_a_reason_posts_the_entry_and_holds(tmp_path):
    g, s, n = setup()
    assert snooze.apply(g, REPO, n, labeled(g, "alice", n, names.LABEL_WONTFIX)) == 1    # no reason
    assert g.repo(REPO)["issues"][str(n)]["state"] == "open"
    assert snooze.apply(g, REPO, n, comment(g, "alice", n, "/wontfix the team runs this scan elsewhere")) == 0
    i = g.repo(REPO)["issues"][str(n)]
    assert i["state"] == "closed" and names.LABEL_WONTFIX in i["labels"]
    posted = [c["body"] for c in g.repo(REPO)["comments"].values() if "```yaml" in c["body"]][0]
    entry = posted.split("```yaml\n", 1)[1].split("\n```", 1)[0]
    p = tmp_path / names.IGNORES_FILE
    p.write_text("version: 1\ndismissed:\n" + entry + "\n")
    ign = config.load_ignores(p, TODAY)
    d = ign.active[s.fingerprint]
    assert d.by == "alice" and d.reason == "the team runs this scan elsewhere" and d.review_by == date(2027, 12, 22)
    # Pending (not merged yet): holds like a 30-day snooze; merged: dismissed for good; a new gap is new.
    assert snooze.suppressed(g, REPO, s.fingerprint, "", None, date(2027, 1, 10)) == "snoozed"
    assert snooze.suppressed(g, REPO, s.fingerprint, "", None, date(2027, 1, 30)) == ""
    assert snooze.suppressed(g, REPO, s.fingerprint, "", ign, date(2027, 6, 1)) == "dismissed"
    other = signal(identity="coverage:infrastructure:helm:iac-scan")
    assert snooze.suppressed(g, REPO, other.fingerprint, "", ign, date(2027, 6, 1)) == ""
    # Past review_by the dismissal expires and the suggestion comes back.
    assert snooze.suppressed(g, REPO, s.fingerprint, "", config.load_ignores(p, date(2027, 12, 23)), date(2027, 12, 23)) == ""


def test_nothing_happens_on_other_issues_or_events():
    g, s, n = setup()
    g.as_actor("alice").request("POST", f"/repos/{REPO}/issues", {"title": "x", "body": names.issue_marker(s.fingerprint)})
    assert snooze.apply(g, REPO, 2, comment(g, "alice", 2, "/snooze 10d")) == 0
    assert g.repo(REPO)["issues"]["2"]["state"] == "open"
    assert snooze.apply(g, REPO, n, comment(g, "alice", n, "looks fine")) == 0
    assert g.repo(REPO)["issues"][str(n)]["state"] == "open"


def test_cmd_ignore_end_to_end(tmp_path):
    (tmp_path / ".harness").mkdir()
    (tmp_path / ".harness" / "self-improve.yml").write_text("enabled: true\n")
    g, s, n = setup()
    g.repo(REPO)["variables"][names.VAR_SWITCH] = "on"
    ev = comment(g, "alice", n, "/snooze 14d")
    state = tmp_path / "state.json"
    state.write_text(json.dumps(g.state))
    (tmp_path / "event.json").write_text(json.dumps(ev))
    env = {k: v for k, v in os.environ.items() if not k.startswith(("HARNESS_", "GITHUB_"))}
    env.update({"PYTHONPATH": str(LIB), "HARNESS_HOME": str(HARNESS), "HARNESS_SI_FAKEGH": str(state),
                "GITHUB_REPOSITORY": REPO, names.VAR_SWITCH: "on"})
    p = subprocess.run([sys.executable, "-m", "harnesslib", "self-improve", "ignore", "--issue", str(n), "--event",
                        str(tmp_path / "event.json")], env=env, capture_output=True, text=True, cwd=str(tmp_path))
    assert p.returncode == 0, p.stderr
    assert json.loads(state.read_text())["repos"][REPO]["issues"][str(n)]["state"] == "closed"


def test_refused_rows_name_who_tried_and_the_event_must_match_the_issue(tmp_path, monkeypatch):
    events = tmp_path / "e.jsonl"
    monkeypatch.setenv("HARNESS_SI_EVENTS", str(events))
    g, s, n = setup()
    snooze.apply(g, REPO, n, labeled(g, "rita", n, names.LABEL_SNOOZE))
    r = json.loads(events.read_text().splitlines()[-1])
    assert r["stage"] == "misuse" and r["actor"] == "rita"
    (tmp_path / ".harness").mkdir()
    (tmp_path / ".harness" / "self-improve.yml").write_text("enabled: true\n")
    g.repo(REPO)["variables"][names.VAR_SWITCH] = "on"
    ev = comment(g, "alice", n, "/snooze 14d")
    ev["issue"] = {"number": n + 7}
    state = tmp_path / "state.json"
    state.write_text(json.dumps(g.state))
    (tmp_path / "event.json").write_text(json.dumps(ev))
    env = {k: v for k, v in os.environ.items() if not k.startswith(("HARNESS_", "GITHUB_"))}
    env.update({"PYTHONPATH": str(LIB), "HARNESS_HOME": str(HARNESS), "HARNESS_SI_FAKEGH": str(state),
                "GITHUB_REPOSITORY": REPO, names.VAR_SWITCH: "on"})
    p = subprocess.run([sys.executable, "-m", "harnesslib", "self-improve", "ignore", "--issue", str(n), "--event",
                        str(tmp_path / "event.json")], env=env, capture_output=True, text=True, cwd=str(tmp_path))
    assert p.returncode == 2 and "not --issue" in p.stderr
    assert json.loads(state.read_text())["repos"][REPO]["issues"][str(n)]["state"] == "open"
