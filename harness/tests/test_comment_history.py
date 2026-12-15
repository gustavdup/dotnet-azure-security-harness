"""3.3 pull request comment: run history in the one comment, change detection, the size cap, the
cancelled-run rule, pass with warnings (headline, label, annotation) and the grouped check table."""
import json
import re
from pathlib import Path

from harnesslib import prcomment as P

HARNESS = Path(__file__).resolve().parent.parent
HINTS = HARNESS / "config" / "fix-hints.yml"
CHECKS = HARNESS / "config" / "checks.yml"
ENV = {"GITHUB_REPOSITORY": "o/r", "GITHUB_RUN_ATTEMPT": "1", "GITHUB_SERVER_URL": "https://github.com"}
QUICK = ("PR-04", "PR-04-KEYS", "PR-02", "PR-02-HX", "PR-05", "PR-09", "WF-01", "WF-02", "HX-SUPPRESS")
HEAVY = ("PR-01", "PR-01-CA", "PR-01-MED", "PR-06", "PR-06-SEC", "PR-07", "PR-07-BASICAUTH")


def _row(cid, outcome="PASS", findings=None, mode="block", reason="ok"):
    return {"check_id": cid, "name": cid, "outcome": outcome, "status": "PASS" if outcome == "PASS" else "FAIL",
            "reason": reason, "mode": mode, "findings": findings or [], "new_findings": len(findings or []),
            "backlog_findings": 0}


def _v(commit="a" * 40, draft=False, block=None, warn=None, when="2026-12-15T10:00:00Z"):
    """A verdict: every check passes unless listed. block/warn: {check: [findings]}."""
    block, warn = block or {}, warn or {}
    rows = []
    for cid in QUICK + HEAVY + ("HX-POLICY",):
        if draft and cid in HEAVY:
            rows.append({**_row(cid), "outcome": "NOT_RUN", "status": "NOT_RUN", "reason": "draft"})
        elif cid in block:
            rows.append(_row(cid, "BLOCK", block[cid], reason="new_findings"))
        elif cid in warn:
            rows.append(_row(cid, "WARN", warn[cid], mode="warn-until:2027-01-11", reason="new_findings"))
        else:
            rows.append(_row(cid))
    overall = "FAIL" if block else ("DRAFT" if draft else "PASS")
    return {"overall": overall, "rows": rows, "commit": commit, "generated_at": when, "warn_gates": [
        {"check_id": c, "flip_date": "2027-01-11", "days_left": 27} for c in warn]}


SQLI = {"rule": "harness-efcore-raw-sql-concatenation", "file": "src/A.cs", "line": 28, "message": "raw sql"}
SECRET = {"rule": "abp-connection-string-password", "file": "src/appsettings.json", "line": 6, "message": "secret (x)"}
VULN = {"package": "System.Data.SqlClient", "version": "4.8.5", "advisory": "https://github.com/advisories/GHSA-98g6-xh36-x2p7",
        "file": "src/M.csproj", "message": "vulnerable package"}


# --------------------------------------------------------------------------- change detection


def test_change_detection_counts_new_and_fixed_findings():
    k1, r1 = P.fingerprints(_v(block={"PR-02-HX": [SQLI]}))
    k2, r2 = P.fingerprints(_v(block={"PR-04": [SECRET]}))
    prev = {"keys": k1, "ran": r1}
    assert P.changes(prev, k2, r2) == (1, 1, 0)
    assert P.changes(None, k2, r2) is None                     # first run: nothing to compare with
    assert P.changes(prev, k1, r1) == (0, 0, 0)


def test_a_moved_line_is_not_new_and_repeats_count():
    moved = {**SQLI, "line": 40}
    k1, r1 = P.fingerprints(_v(block={"PR-02-HX": [SQLI]}))
    k2, r2 = P.fingerprints(_v(block={"PR-02-HX": [moved]}))
    assert P.changes({"keys": k1, "ran": r1}, k2, r2) == (0, 0, 0)
    k3, r3 = P.fingerprints(_v(block={"PR-02-HX": [SQLI, {**SQLI, "line": 50}]}))
    assert P.changes({"keys": k1, "ran": r1}, k3, r3) == (1, 0, 0)  # the same rule twice in a file: one new


def test_draft_and_full_runs_compare_only_checks_that_ran_in_both():
    full = _v(block={"PR-01": [VULN], "PR-02-HX": [SQLI]})
    draft = _v(draft=True, block={"PR-02-HX": [SQLI]})
    kf, rf = P.fingerprints(full)
    kd, rd = P.fingerprints(draft)
    assert "PR-01" not in rd
    assert P.changes({"keys": kf, "ran": rf}, kd, rd) == (0, 0, 0)   # back to draft: PR-01 is not "fixed"
    assert P.changes({"keys": kd, "ran": rd}, kf, rf) == (0, 0, 0)   # ready: PR-01 is not "new"


def test_fingerprints_hold_no_finding_text():
    keys, _ = P.fingerprints(_v(block={"PR-04": [SECRET]}))
    blob = json.dumps(keys)
    assert "appsettings" not in blob and "abp-" not in blob and all(re.fullmatch(r"[A-Z0-9-]+:[0-9a-f~][0-9a-f]{11}(#\d+)?", k) for k in keys)


# --------------------------------------------------------------------------- the cancelled-run rule


def _latest(st):
    return f"### Security harness: run {st['run']}\n\ncontent of run {st['run']}"


def test_a_cancelled_run_writes_nothing():
    pl = P.plan(None, _v(), _latest, "10", "1", "u", verdict_job="cancelled")
    assert pl.skip and not pl.body


def test_an_older_run_never_overwrites_a_newer_one():
    body = P.plan(None, _v(), _latest, "20", "1", "u").body
    pl = P.plan(body, _v(), _latest, "10", "1", "u")             # superseded run finishing late
    assert pl.skip and "newer run" in pl.skip
    pl = P.plan(body, _v(), _latest, "20", "1", "u")             # the comment job re-run: same run
    assert not pl.skip and "Earlier runs" not in pl.body
    pl2 = P.plan(body, _v(), _latest, "20", "2", "u")            # re-run attempt: replaced in place
    assert not pl2.skip and "Earlier runs" not in pl2.body
    assert P.plan(pl2.body, _v(), _latest, "20", "1", "u").skip  # attempt 1 after attempt 2


def test_a_run_without_a_verdict_is_never_kept_as_an_earlier_run():
    b1 = P.plan(None, _v(), _latest, "10", "1", "u").body
    b2 = P.plan(b1, None, _latest, "11", "1", "u").body          # crashed: shown while it is the latest
    assert "content of run 11" in b2 and b2.count("<details><summary>") == 1
    b3 = P.plan(b2, _v(), _latest, "12", "1", "u").body
    assert b3.count("<details><summary>") == 1 and "content of run 10" in b3 and "content of run 11" not in b3


def test_a_comment_from_before_3_3_starts_the_history_fresh():
    old = P.MARKER + "\n### Security harness: PASS: nothing blocks this pull request\n"
    pl = P.plan(old, _v(), _latest, "10", "1", "u")
    assert not pl.skip and "Earlier runs" not in pl.body and pl.body.startswith(P.MARKER)


def test_bad_state_is_no_history_never_an_error():
    for junk in (P.MARKER + "\n<!-- harness-state !!! -->", P.MARKER + "\n<!-- harness-state bm90IGpzb24= -->",
                 P.MARKER + "\n<!-- harness-state " + P._b64({"run": 5}) + " -->\nx\n<!-- harness-history -->\n<!-- harness-run zz -->"):
        assert not P.plan(junk, _v(), _latest, "10", "1", "u").skip


# --------------------------------------------------------------------------- the size cap


def test_near_the_cap_the_oldest_runs_keep_their_summary_line():
    big = "x" * 9000
    body = None
    for i in range(1, 16):
        body = P.plan(body, _v(commit=f"{i:040d}"), lambda st: f"### head\n\nrun {st['run']} {big}", str(i), "1",
                      f"https://github.com/o/r/actions/runs/{i}").body
        assert len(body) <= P.COMMENT_LIMIT
    p = P.parse(body)
    assert len(p.entries) == 14 and P.TRIM_NOTE in body
    full = [st for st, _ in p.entries if not st.get("short")]
    short = [st for st, _ in p.entries if st.get("short")]
    assert full and short and int(full[-1]["run"]) > int(short[0]["run"])     # the newest keep their content
    assert "run 15 " in body and f"run 14 {big}" in body and f"run 1 {big}" not in body
    assert "[run](https://github.com/o/r/actions/runs/1)" in body              # a trimmed run keeps its line


def test_runs_that_do_not_fit_even_as_a_line_are_left_out_with_a_note():
    entries = [({"run": str(i), "attempt": "1", "time": "2026-12-15T10:00:00Z", "commit": "a" * 40, "mode": "full",
                 "result": "passed", "new": 0, "fixed": 0, "short": True, "url": "https://github.com/o/r/actions/runs/1"}, "")
               for i in range(2000, 1, -1)]
    body = P.compose({"run": "2001"}, "latest", entries)
    assert len(body) <= P.COMMENT_LIMIT and "_Not shown: the " in body and "oldest runs (size limit)" in body


# --------------------------------------------------------------------------- the whole flow


class FakeAPI:
    def __init__(self, repo_labels=(P.WARN_LABEL,), create_status=201):
        self.comments, self.labels, self.calls = [], [], []
        self.repo_labels, self.create_status, self.created = list(repo_labels), create_status, []

    def __call__(self, method, path, body=None):
        self.calls.append((method, path))
        if path.startswith("/repos/o/r/labels"):
            if method == "GET":
                return (200, {}) if P.WARN_LABEL in self.repo_labels else (404, None)
            if method == "POST":
                self.created.append(body)
                if self.create_status == 201:
                    self.repo_labels.append(body["name"])
                return self.create_status, {}
        if "/comments" in path and method == "GET":
            return 200, [c for c in self.comments]
        if path.endswith("/5/comments") and method == "POST":
            self.comments.append({"id": 1, "body": body["body"], "user": {"login": P.BOT_LOGIN}})
            return 201, {}
        if method == "PATCH":
            self.comments[0]["body"] = body["body"]
            return 200, {}
        if path.startswith("/repos/o/r/issues/5/labels"):
            if method == "GET":
                return 200, [{"name": n} for n in self.labels]
            if method == "POST":
                self.labels += body["labels"]
                return 200, []
            if method == "DELETE":
                name = path.rsplit("/", 1)[1].replace("%3A", ":").replace("%20", " ")
                self.labels.remove(name)
                return 200, []
        return 404, None


def _run(tmp_path, api, verdict, run_id, verdict_job="success"):
    vp = tmp_path / f"v{run_id}.json"
    vp.write_text(json.dumps(verdict)) if verdict is not None else None
    return P.run(vp, HINTS, 5, "dev", "o/r", env={**ENV, "GITHUB_RUN_ID": str(run_id), "VERDICT_JOB_RESULT": verdict_job}, api=api)


def test_two_drafts_ready_a_failing_full_run_and_a_fix_make_one_comment_with_four_dropdowns(tmp_path):
    api = FakeAPI()
    _run(tmp_path, api, _v(commit="1" * 40, draft=True, block={"PR-02-HX": [SQLI]}, when="2026-12-15T09:00:00Z"), 101)
    _run(tmp_path, api, _v(commit="2" * 40, draft=True, when="2026-12-15T09:10:00Z"), 102)
    _run(tmp_path, api, _v(commit="2" * 40, when="2026-12-15T09:20:00Z"), 103)           # ready for review
    _run(tmp_path, api, None, 104, verdict_job="cancelled")                               # superseded push: nothing
    _run(tmp_path, api, _v(commit="3" * 40, block={"PR-01": [VULN], "PR-04": [SECRET]}, when="2026-12-15T09:30:00Z"), 105)
    code, body, posted = _run(tmp_path, api, _v(commit="4" * 40, when="2026-12-15T09:40:00Z"), 106)
    assert code == 0 and len(api.comments) == 1 and body == api.comments[0]["body"]
    p = P.parse(body)
    assert [st["run"] for st, _ in p.entries] == ["105", "103", "102", "101"]             # newest first, no 104
    assert body.count("<details><summary>2026-12-15") == 4
    s = {st["run"]: P.summary_line(st) for st, _ in p.entries}
    assert s["101"] == "2026-12-15 09:00 UTC · commit 1111111 · draft (quick checks) · blocked (1 check) · first run"
    assert s["102"].endswith("draft (quick checks) · quick checks passed · 0 new, 1 fixed")
    assert s["103"].endswith("full checks · passed · 0 new, 0 fixed")
    assert s["105"].endswith("full checks · blocked (2 checks) · 2 new, 0 fixed")
    assert "Since the run before: 0 new findings, 2 fixed" in body.split(P.HISTORY_TAG)[0]
    # Each dropdown opens to that run's own table as it was.
    entry105 = dict((st["run"], t) for st, t in p.entries)["105"]
    assert "System.Data.SqlClient" in entry105 and "<sub>PR-04</sub>" in entry105 and "[run summary](https://github.com/o/r/actions/runs/105)" in entry105
    assert "This comment is updated" not in body.split(P.HISTORY_TAG)[1]
    assert "System.Data.SqlClient" not in body.split(P.HISTORY_TAG)[0]


def test_pass_with_warnings_headline_label_and_annotation(tmp_path):
    api = FakeAPI()
    v = _v(warn={"PR-02": [SQLI]})
    code, body, _ = _run(tmp_path, api, v, 201)
    assert "### Security harness: PASSED WITH 1 WARNING: nothing blocks yet" in body
    assert "<details open><summary>Warnings (1)" in body
    assert api.labels == [P.WARN_LABEL]
    _run(tmp_path, api, _v(warn={"PR-02": [SQLI], "PR-07": [SQLI]}), 202)
    assert api.labels == [P.WARN_LABEL] and "PASSED WITH 2 WARNINGS" in api.comments[0]["body"]
    assert sum(1 for c in api.calls if c[0] == "POST" and "labels" in c[1]) == 1           # not added twice
    _run(tmp_path, api, _v(), 203)
    assert api.labels == [] and "PASS: nothing blocks this pull request" in api.comments[0]["body"]
    _run(tmp_path, api, _v(block={"PR-04": [SECRET]}, warn={"PR-02": [SQLI]}), 204)       # blocked: no label
    assert api.labels == [] and "<details><summary>Warnings (1)" in api.comments[0]["body"]
    vp = tmp_path / "w.json"
    vp.write_text(json.dumps(v))
    _, notes = P.check_output(vp, HINTS, env={})
    warns = [n for n in notes if n.startswith("::warning ")]
    assert len(warns) == 1 and "PR-02" in warns[0] and "blocks from 2027-01-11" in warns[0]


def test_the_label_is_left_alone_on_a_cancelled_run_and_label_errors_never_fail(tmp_path):
    api = FakeAPI()
    api.labels = [P.WARN_LABEL]
    _run(tmp_path, api, None, 301, verdict_job="cancelled")
    assert api.labels == [P.WARN_LABEL] and not api.comments
    assert P.sync_label(lambda m, p, b=None: (403, None), "o/r", 5, True).startswith("label not read")
    assert P.sync_label(lambda m, p, b=None: (_ for _ in ()).throw(OSError()), "o/r", 5, True).startswith("label error")


# --------------------------------------------------------------------------- the grouped table


def test_grouped_table_uses_checks_yml_titles_and_collapses_internals():
    ctx = P.Context(checks=P.load_checks(CHECKS))
    v = _v(block={"PR-04": [SECRET]})
    v["rows"] += [_row("HX-SELFTEST"), _row("HX-ACTIONLINT"), _row("HX-RESULTS")]
    body = P.render(v, P.Hints.load(HINTS), ctx)
    table = body.split("**All checks**")[1]
    groups = re.findall(r"^\| \*\*([^*]+)\*\* \|", table, re.M)
    assert groups == list(P.GROUPS)
    assert "Secrets in code<br><sub>PR-04" in table and "Always blocks | **Blocked (1)**" in table
    assert "Result files readable and unchanged<br><sub>HX-RESULTS" in table.split("Harness internals")[0]
    assert "Harness settings valid<br><sub>HX-POLICY" in table
    internals = table.split("<summary>Harness internals")[1]
    assert "<sub>HX-SELFTEST" in internals and "<sub>HX-ACTIONLINT" in internals
    assert "Warns until 2027-01-11" in P.grouped_table([_row("PR-02", "WARN", [SQLI], mode="warn-until:2027-01-11")], ctx)[3]


def test_a_failing_internal_check_is_shown_in_the_table():
    ctx = P.Context(checks=P.load_checks(CHECKS))
    lines = "\n".join(P.grouped_table([_row("PR-04"), _row("HX-SELFTEST", "BLOCK", reason="tests_failed")], ctx))
    assert "<sub>HX-SELFTEST" in lines and "Harness internals" not in lines


def test_without_checks_yml_fields_the_ids_and_fallbacks_are_used():
    ctx = P.Context()
    lines = "\n".join(P.grouped_table([_row("PR-04"), _row("PR-99-NEW")], ctx))
    assert "| **Secrets** |" in lines and "| **Other** |" in lines and "PR-99-NEW<br><sub>PR-99-NEW" in lines


def test_dashboard_check_rows_carry_warnings_on_schema_2(monkeypatch):
    from harnesslib import __main__ as M
    v = _v(warn={"PR-02": [SQLI]})
    for r in v["rows"]:
        r.setdefault("owner", "o")
    v["harness_version"] = "3.3.0"
    v["warn_gates"] = []
    monkeypatch.setenv("HARNESS_AZURE_SCHEMA", "2")
    rows = [r for r in M._dashboard_rows(v) if r["RecordType"] == "check"]
    assert rows and all(r["warnings"] == 1 for r in rows)
    monkeypatch.setenv("HARNESS_AZURE_SCHEMA", "1")
    assert all("warnings" not in r for r in M._dashboard_rows(v) if r["RecordType"] == "check")


def test_a_missing_repo_label_is_created_yellow_and_a_refusal_never_fails(tmp_path):
    api = FakeAPI(repo_labels=())
    code, _, _ = _run(tmp_path, api, _v(warn={"PR-02": [SQLI]}), 401)
    assert code == 0 and api.labels == [P.WARN_LABEL]
    assert api.created == [{"name": P.WARN_LABEL, "color": "fbca04", "description": "Harness verdict passed with warnings"}]
    api = FakeAPI(repo_labels=(), create_status=403)
    note = P.sync_label(api, "o/r", 5, True)
    assert "label not created in the repo (403)" in note
    code, _, posted = _run(tmp_path, api, _v(warn={"PR-02": [SQLI]}), 402)
    assert code == 0 and posted.action == "created"


def test_the_summary_shows_the_pushed_commit_not_the_merge_commit():
    pl = P.plan(None, _v(commit="m" * 40), _latest, "10", "1", "u", head_sha="b" * 40)
    assert pl.state["commit"] == "b" * 40
    assert P.plan(None, _v(commit="c" * 40), _latest, "10", "1", "u", head_sha="not-a-sha").state["commit"] == "c" * 40


def test_a_check_seen_without_findings_on_one_side_is_not_compared():
    """A row that lost its findings sidecar (detail only) vs the same check with findings: no new or fixed."""
    k1, r1 = P.fingerprints(_v(block={"PR-04": []}))
    k2, r2 = P.fingerprints(_v(block={"PR-04": [SECRET], "PR-06": [{"test": "T.A", "message": "test failed: T.A"}]}))
    assert P.changes({"keys": k1, "ran": r1}, k2, r2) == (1, 0, 1)
    st = {"new": 1, "fixed": 0, "nc": 1, "mode": "full", "result": "blocked (2 checks)"}
    assert P.summary_line(st).endswith("1 new, 0 fixed; 1 check not compared (findings unavailable)")
    assert "1 check not compared (findings unavailable)." in P.since_line(st)


def test_a_run_after_a_crashed_run_is_not_called_the_first_run():
    b1 = P.plan(None, _v(), _latest, "10", "1", "u").body
    b2 = P.plan(b1, None, _latest, "11", "1", "u").body
    pl = P.plan(b2, _v(), _latest, "12", "1", "u")
    assert P.summary_line(pl.state).endswith("not compared")
    assert P.summary_line(P.parse(pl.body).entries[0][0]).endswith("first run")


def test_a_latest_run_at_the_size_limit_keeps_the_history_markers():
    many = {"PR-02": [{**SQLI, "file": f"src/F{i}.cs"} for i in range(400)]}
    body = P.plan(None, _v(block=many), lambda st: "x" * 60000, "1", "1", "u").body
    body = P.plan(body, _v(block=many), lambda st: "y" * 60000, "2", "1", "u").body
    assert len(body) <= P.COMMENT_LIMIT and P.HISTORY_TAG in body
    assert [st["run"] for st, _ in P.parse(body).entries] == ["1"]


def test_the_comment_job_is_skipped_on_a_cancelled_run():
    import yaml
    wf = yaml.safe_load((HARNESS.parent / ".github" / "workflows" / "pr-gate.yml").read_text())
    job = wf["jobs"]["comment"]
    assert "!cancelled()" in job["if"] and "always()" not in job["if"]
    assert job["steps"][-1]["env"]["VERDICT_JOB_RESULT"] == "${{ needs.verdict.result }}"


def test_results_for_an_older_commit_say_so(tmp_path):
    api = FakeAPI()
    newer = "f" * 40
    orig = api.__call__

    def call(method, path, body=None):
        if path == "/repos/o/r/pulls/5":
            return 200, {"head": {"sha": newer}}
        return orig(method, path, body)
    vp = tmp_path / "v.json"
    vp.write_text(json.dumps(_v()))
    env = {**ENV, "GITHUB_RUN_ID": "9", "HEAD_SHA": "e" * 40}
    _, body, _ = P.run(vp, HINTS, 5, "dev", "o/r", env=env, api=call)
    assert "These results are for an older commit (eeeeeee); a newer run is in progress or was cancelled." in body
    assert "Commit `eeeeeee`" in body
    _, body, _ = P.run(vp, HINTS, 5, "dev", "o/r", env={**env, "GITHUB_RUN_ID": "10", "HEAD_SHA": newer}, api=call)
    assert "older commit" not in body.split(P.HISTORY_TAG)[0]
