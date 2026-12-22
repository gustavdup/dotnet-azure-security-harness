"""4.0.0 group C2: ownership routing from owners.yml, and the weekly exception and backlog report
(row 20). Offline, synthetic repos only."""
from __future__ import annotations

import dataclasses
import os
import subprocess
import sys
from datetime import date
from pathlib import Path

import pytest

from harnesslib.policy import PolicyError
from harnesslib.selfimprove import backlog_report as B, config, issues, names, routing, snooze
from harnesslib.selfimprove.model import Signal

HARNESS = Path(__file__).resolve().parents[1]
LIB = HARNESS / "lib"
sys.path.insert(0, str(HARNESS / "validate" / "plants" / "fakegh"))
import fakeapi  # noqa: E402

REPO = "acme/app"
TODAY = date(2026, 12, 22)


def owners(tmp_path, extra=""):
    p = tmp_path / "owners.yml"
    p.write_text('version: 1\nowners:\n  "[Dev lead]": "@dev-one"\n  "[Security owner]": "@acme/sec-team"\n'
                 '  "[Network owner]": "@net-one"\n' + extra)
    return p


# ---------------------------------------------------------------- routing


def test_default_routing_per_category(tmp_path):
    p = owners(tmp_path)
    r = routing.route("missing-test", ["tests/"], p)
    assert r.assignees == ["dev-one"] and r.reviewers == ["dev-one"] and r.teams == []
    r = routing.route("new-gate", [], p)
    assert r.assignees == [] and r.teams == ["acme/sec-team"] and r.reviewers == ["dev-one"]   # a team is never assigned


def test_routes_by_path_and_category_first_match_wins(tmp_path):
    p = owners(tmp_path, 'routes:\n  - paths: ["infra/**", "**/*.tf"]\n    assignee: "[Network owner]"\n'
                         '    reviewers: ["[Network owner]", "@ops-two"]\n'
                         '  - category: missing-test\n    assignee: "@qa-one"\n')
    r = routing.route("repo-config", ["infra/main.tf"], p)
    assert r.assignees == ["net-one"] and r.reviewers == ["net-one", "ops-two"]
    assert routing.route("repo-config", ["modules/x/y.tf"], p).assignees == ["net-one"]
    assert routing.route("missing-test", ["tests/A.cs"], p).assignees == ["qa-one"]
    assert routing.route("repo-config", ["src/A.cs"], p).assignees == ["dev-one"]


def test_bots_agents_and_unmapped_roles_route_to_nobody(tmp_path, monkeypatch):
    p = tmp_path / "owners.yml"
    p.write_text('owners:\n  "[Dev lead]": "@helper[bot] @agent-user @real-one"\n')
    monkeypatch.setenv("HARNESS_AGENT_LOGINS", "agent-user")
    assert routing.route("dependency-fix", [], p).assignees == ["real-one"]
    assert routing.route("harness-fix", [], p).assignees == []          # [Security owner] not mapped: nobody
    assert routing.route("harness-fix", [], tmp_path / "missing.yml").assignees == []
    assert routing.owner_logins("[Dev lead]", p) == ["real-one"]


def test_bad_routes_are_a_configuration_error(tmp_path):
    with pytest.raises(PolicyError):
        routing.route("repo-config", [], owners(tmp_path, "routes: {a: 1}\n"))
    with pytest.raises(PolicyError):
        routing.route("repo-config", [], owners(tmp_path, "routes:\n  - {paths: [a], merge: true}\n"))


def test_new_task_issue_is_assigned_by_routing(tmp_path, monkeypatch):
    sdir = tmp_path / ".harness"
    sdir.mkdir()
    owners(sdir)
    monkeypatch.setenv("HARNESS_SETTINGS_DIR", str(sdir))
    g = fakeapi.FakeGitHub.empty(REPO)
    s = Signal(kind="coverage", category="missing-test", repo=REPO, identity="coverage:critical-path:sign-in:test",
               title="Sign-in has no test")
    n = issues.open_or_update(g, REPO, s, dataclasses.replace(config.load(), enabled=True))
    assert g.repo(REPO)["issues"][str(n)]["assignees"] == ["dev-one"]


# ---------------------------------------------------------------- backlog report


def settings_dir(tmp_path):
    d = tmp_path / ".harness"
    d.mkdir()
    (d / "suppressions.yml").write_text(
        "version: 1\nsuppressions:\n"
        "  - {id: S-1, check: PR-05, finding: Acme.App.Users.Find, reason: legacy code, owner: \"[Security owner]\", "
        "severity: high, created: 2026-12-01, expires: 2027-01-05}\n"
        "  - {id: S-2, check: PR-05, finding: Acme.App.Users.List, reason: later, owner: \"[Security owner]\", "
        "severity: high, created: 2026-12-01, expires: 2027-03-30}\n")
    (d / "rollout.yml").write_text(
        "version: 1\ndefault: block\ngates:\n"
        "  PR-05: { mode: block-new, backlog_blocks_from: 2027-01-05, owner: \"[Security owner]\" }\n"
        "  PR-02: { mode: block-new, backlog_blocks_from: 2027-03-01, owner: \"[Security owner]\" }\n")
    (d / names.IGNORES_FILE).write_text(
        "version: 1\ndismissed:\n"
        "  - {fingerprint: aaaaaaaaaaaaaaaaaaaaaaaa, signal: \"coverage:language:go:code-scanning\", reason: elsewhere, "
        "by: alice, date: 2026-01-10, review_by: 2027-01-10}\n"
        "  - {fingerprint: bbbbbbbbbbbbbbbbbbbbbbbb, reason: old, by: alice, date: 2025-12-01, review_by: 2026-12-01}\n"
        "  - {fingerprint: cccccccccccccccccccccccc, reason: far, by: alice, date: 2026-12-01}\n")
    return d


class S:
    accepted_gaps = ({"signal": "coverage:ecosystem:cargo:dependabot", "owner": "alice", "reason": "r", "expires": "2027-01-02"},
                     {"signal": "coverage:ecosystem:composer:dependabot", "owner": "alice", "reason": "r", "expires": "2027-06-01"})


def test_local_sections(tmp_path):
    rep = B.build(TODAY, 30, S(), settings_dir=settings_dir(tmp_path))
    sec = rep.sections
    assert len(sec["Suppressions expiring or expired"]) == 1 and "S-1" in sec["Suppressions expiring or expired"][0]
    flips = sec["Gates and baselines about to start blocking"]
    assert len(flips) == 1 and flips[0].startswith("PR-05 ") and "blocks 2027-01-05 (in 14 days)" in flips[0]
    assert len(sec["Accepted gaps expiring"]) == 1 and "cargo" in sec["Accepted gaps expiring"][0]
    dis = sec["Dismissed suggestions due for review"]
    assert len(dis) == 2 and any("aaaa" in x and "review by 2027-01-10" in x for x in dis)
    assert any("bbbb" in x and "raised again" in x for x in dis)
    assert len(rep.problems) == 1 and "GitHub was not read" in rep.problems[0]
    md = rep.markdown()
    assert md.split("\n", 1)[0] == names.MARK_BACKLOG and "## Suppressions expiring or expired" in md


def test_unreadable_settings_are_listed_not_fatal(tmp_path):
    d = settings_dir(tmp_path)
    (d / "suppressions.yml").write_text("suppressions: {x: 1}\n")
    (d / names.IGNORES_FILE).write_text("version: 1\ndismissed:\n  - {fingerprint: nothex, reason: r, by: a, date: 2026-01-01}\n")
    rep = B.build(TODAY, 30, S(), settings_dir=d)
    assert any("suppressions.yml" in p for p in rep.problems) and any(names.IGNORES_FILE in p for p in rep.problems)


def _github_state(tmp_path):
    g = fakeapi.FakeGitHub.empty(REPO)
    g.repo(REPO)["collaborators"]["alice"] = "write"
    st = dataclasses.replace(config.load(), enabled=True)
    mk = lambda ident, cat="repo-config": Signal(kind="coverage", category=cat, repo=REPO, identity=ident, title=ident)  # noqa: E731
    open_n = issues.open_or_update(g, REPO, mk("coverage:language:go:code-scanning"), st)
    g.request("POST", f"/repos/{REPO}/issues/{open_n}/labels", {"labels": [names.LABEL_WAITING]})
    sn = issues.open_or_update(g, REPO, mk("coverage:infrastructure:terraform:iac-scan"), st)
    g.as_actor("alice").request("POST", f"/repos/{REPO}/issues/{sn}/comments", {"body": "/snooze 10d"})
    snooze.apply(g, REPO, sn, {"action": "created", "comment": {"body": "/snooze 10d", "user": g.user("alice")},
                               "sender": g.user("alice")})
    dn = issues.open_or_update(g, REPO, mk("coverage:pipeline:jenkins:gate"), st)
    g.as_actor("alice").request("POST", f"/repos/{REPO}/issues/{dn}/comments", {"body": "/wontfix not used"})
    snooze.apply(g, REPO, dn, {"action": "created", "comment": {"body": "/wontfix not used", "user": g.user("alice")},
                               "sender": g.user("alice")})
    issues.sync_findings(g, REPO, {"workflow": "repo-nightly", "today": "2026-11-01", "rows": [
        {"check_id": "PR-02", "outcome": "WARN", "owner": "", "severity": "high", "findings": [{"file": "src/A.cs", "rule": "r"}]}]})
    return g, (open_n, sn, dn)


def test_github_sections_and_one_issue_kept_current(tmp_path):
    g, (open_n, sn, dn) = _github_state(tmp_path)
    rep = B.build(TODAY, 30, S(), settings_dir=settings_dir(tmp_path), gh=g, repo=REPO)
    sec = rep.sections
    assert any(f"#{open_n} " in x and "harness-waiting" in x for x in sec["Open self-improvement tasks"])
    assert any(f"#{sn} " in x and "2027-01-01" in x for x in sec["Snoozed suggestions ending"])
    assert any(f"#{dn} " in x for x in sec["Dismissals waiting for the ignores file entry"])
    assert len(sec["Finding issues past their due date"]) == 1
    n = B.publish(g, REPO, rep)
    comments = lambda: [c for c in g.repo(REPO)["comments"].values() if c["issue_number"] == n]  # noqa: E731
    assert len(comments()) == 1
    assert B.publish(g, REPO, rep) == n
    reports = [i for i in g.repo(REPO)["issues"].values() if i["body"].startswith(names.MARK_BACKLOG)]
    assert len(reports) == 1 and len(comments()) == 2
    # A person's issue that looks like the report is not taken over.
    g2 = fakeapi.FakeGitHub.empty(REPO)
    g2.as_actor("mallory").request("POST", f"/repos/{REPO}/issues", {"title": "x", "body": names.MARK_BACKLOG})
    empty = B.Report(TODAY, 30)
    assert B.publish(g2, REPO, empty) == 2 and len(g2.repo(REPO)["comments"]) == 0    # nothing due: no comment


def test_cmd_backlog_report_dry_run_writes_out_only(tmp_path):
    d = settings_dir(tmp_path)
    (d / "self-improve.yml").write_text("enabled: true\n")
    out = tmp_path / "report.md"
    env = {k: v for k, v in os.environ.items() if not k.startswith(("HARNESS_", "GITHUB_"))}
    env.update({"PYTHONPATH": str(LIB), "HARNESS_HOME": str(HARNESS), names.VAR_FINDING_ISSUES: "on"})
    p = subprocess.run([sys.executable, "-m", "harnesslib", "self-improve", "backlog-report", "--out", str(out), "--dry-run"],
                       env=env, capture_output=True, text=True, cwd=str(tmp_path))
    assert p.returncode == 0, p.stderr
    assert out.read_text().startswith(names.MARK_BACKLOG)
    p = subprocess.run([sys.executable, "-m", "harnesslib", "self-improve", "backlog-report"],
                       env=env, capture_output=True, text=True, cwd=str(tmp_path))
    assert p.returncode == 2 and "dry-run" in p.stderr
    del env[names.VAR_FINDING_ISSUES]
    env[names.VAR_SWITCH] = "on"          # the self-improvement switch does not turn it on
    p = subprocess.run([sys.executable, "-m", "harnesslib", "self-improve", "backlog-report", "--dry-run"],
                       env=env, capture_output=True, text=True, cwd=str(tmp_path))
    assert p.returncode == 0 and "finding issues and the backlog report are off" in p.stdout

