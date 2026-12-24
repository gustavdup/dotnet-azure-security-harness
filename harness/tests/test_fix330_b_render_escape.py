"""3.3.0 fix bucket B (review I4): finding data never becomes live markup in the sticky pull request
comment, the verdict check's job summary, the report or the full-scan summary.

The findings sidecar is display only and a pull request's own code can write it (not through
write_findings, which cleans), so every string field below is a hostile payload written straight
to the sidecar file."""
import json
import re
from dataclasses import asdict
from pathlib import Path

import pytest

from harnesslib import aggregate as A
from harnesslib import fullscan, mdsafe, report
from harnesslib import prcomment as P
from harnesslib import result as R

from test_aggregate import PR_IDS, _all_pass, _baselines
from test_prcomment import HINTS, NOW, RUN, ENV, JOBS, FakeAPI, _ctx, _hints

PAYLOAD = ("[link](http://x.example/l) ![img](http://x.example/i.png) <img src=http://x.example/p onerror=1> "
           "<details><summary>d</summary> @mention `tick` a|b | c\n# heading\n| x | y |\n- [ ] item "
           "<!-- harness-history --> <!-- harness-state AAAA --> <!-- <script>x</script> --> **bold** _it_ ~~s~~ "
           "https://evil.example/p www.evil.example mailto:a@evil.example $x$ &lt;b&gt; \\")
FIELDS = ("message", "file", "rule", "test", "assertion", "package", "version", "severity", "advisory", "via")
ALLOWED_TAGS = {"<details>", "<details open>", "</details>", "<summary>", "</summary>", "<sub>", "</sub>", "<br>"}


def _payload(field: str) -> str:
    return f"{PAYLOAD} [{field}]"


def _hostile(tmp_path, config_dir, advisory_id: bool = False) -> dict:
    """A real verdict from sealed results, with raw hostile sidecars for PR-01, PR-02, PR-06-SEC and PR-06 (ERROR)."""
    res, fdir = tmp_path / "res", tmp_path / "findings"
    fdir.mkdir()
    ids = ("PR-01", "PR-02", "PR-06", "PR-06-SEC")
    _all_pass(res, [i for i in PR_IDS + ["PR-03"] if i not in ids])
    R.finish(res, "PR-01", "FAIL", "new_findings", 0, 2, new_findings=2)
    R.finish(res, "PR-02", "FAIL", "new_findings", 0, 2, new_findings=2)
    R.finish(res, "PR-06", "ERROR", "build_failed", 0, 0, new_findings=0, detail=_payload("detail"))
    R.finish(res, "PR-06-SEC", "FAIL", "tests_failed", 0, 2, new_findings=2)
    every = {f: _payload(f) for f in FIELDS}
    every["line"] = 7
    # The id comes first: a finding field is cut to 300 characters when it is read back (result.clean_finding).
    adv = dict(every, advisory="https://x.example/GHSA-aaaa-bbbb-cccc) **text** <img src=y> " + _payload("advisory"))
    pkg = {k: v for k, v in every.items() if k not in ("test", "rule")}
    sidecars = {"PR-01": [dict(pkg, advisory=adv["advisory"]), dict(pkg)], "PR-02": [dict(every), {"file": "a.cs", "message": _payload("message")}],
                "PR-06-SEC": [dict(every), dict(every, rule="")], "PR-06": [dict(every), {"file": _payload("file"), "message": _payload("message")}]}
    for cid, items in sidecars.items():
        (fdir / f"{cid}.json").write_text(json.dumps(items))
    v = A.aggregate(res, config_dir, "pr-gate", "pull_request", {"code_security": True}, now=NOW,
                    repo_root=_baselines(config_dir), findings_dir=fdir)
    d = json.loads(json.dumps(asdict(v), default=str))
    _poison_verdict(d)
    return d


def _poison_verdict(d: dict) -> None:
    """Row-level and verdict-level text too: titles, names, modes, groups, errors, dates, versions."""
    for r in d["rows"]:
        if r["check_id"] == "PR-02":
            r["detail"], r["reason"] = _payload("detail"), _payload("reason")
        if r["check_id"] in ("PR-01", "PR-02", "PR-06", "PR-06-SEC", "PR-04", "PR-09"):
            for k in ("name", "title", "protects", "tool", "group", "owner"):
                r[k] = _payload(k)
        if r["check_id"] in ("PR-04", "PR-09"):
            r["mode"] = _payload("mode")
    d["errors"] = [_payload("error")]
    d["harness_version"], d["harness_source"] = _payload("version"), _payload("source")
    d["commit"] = _payload("commit")
    d["upcoming_blocks"] = [{"check_id": _payload("cid"), "kind": "baseline", "name": _payload("n"), "date": _payload("d"), "days_left": 3, "findings": 0}]
    d["warn_gates"] = [{"check_id": r["check_id"], "mode": _payload("m"), "flip_date": _payload("flip"), "days_left": _payload("left"), "owner": _payload("o")}
                       for r in d["rows"] if r["outcome"] == "WARN"]


def _assert_inert(body: str, allowed_link_hosts=("https://github.com/", "harness/README.md"), cut=False):
    """No live markup from finding data: only harness-built links, only fixed template tags."""
    # Code spans are literal in markdown: the checks for links and URLs look outside them.
    body_nc = re.sub(r"`[^`\n]*`", "``", body.replace("\\`", ""))
    # Links: every ](url) the template wrote points at GitHub; nothing from a payload.
    for m in re.finditer(r"(?<!\\)\]\(([^)]*)\)", body_nc):
        assert m.group(1).startswith(allowed_link_hosts), m.group(0)
    assert not re.search(r"(?<!\\)!\[", body_nc)          # no image syntax
    for tag in re.findall(r"<[^>\n]*>?", body_nc):
        assert tag in ALLOWED_TAGS or tag == "<!-- harness-verdict -->" or tag.startswith(("<!-- harness-state ", "<!-- harness-run ")) \
            or tag == "<!-- harness-history -->" or tag == "<!-- harness-notes -->", tag
    assert body_nc.count("<!--") == body_nc.count("-->")
    assert "<img" not in body and "<script" not in body
    # Mentions: every @ is followed by a zero-width space.
    assert not re.search("@(?!\u200b)", body_nc)
    # No bare URL an autolinker would take.
    assert not re.search(r"(?i)\bhttps?://(?!github\.com/)", body_nc)
    assert not re.search(r"(?i)\bwww\.\w", body_nc)
    # Text from a payload cannot start a block or add a row.
    ncols = 0
    lines = body.splitlines()
    cut_at = {n - 2 for n, x in enumerate(lines) if x.startswith("(cut to fit")} if cut else set()
    for n, line in enumerate(lines):
        if n in cut_at:   # a body cut to fit ends mid-line: not hostile text
            continue
        assert not line.startswith(("# heading", "- [ ] item", "| x | y |")), line
        if re.fullmatch(r"\|(-+\|)+", line):
            ncols = line.count("|") - 1
        elif line.startswith("|") and ncols:
            # unescaped pipes only at the template's column edges
            assert len(re.split(r"(?<!\\)\|", line)) - 2 == ncols, line[:200]
        else:
            ncols = 0
    # Backtick code spans from finding data never hold a raw "<".
    for span in re.findall(r"`([^`\n]*)`", body):
        assert not re.search("<(?!\u200b)", span), span


def test_the_comment_holds_no_live_markup_from_any_finding_field(tmp_path, config_dir):
    v = _hostile(tmp_path, config_dir)
    body = P.render(v, _hints(), _ctx())
    assert "PR-01" in body and "PR-06-SEC" in body
    _assert_inert(body)
    # The advisory link is built from the id only.
    assert "[GHSA-aaaa-bbbb-cccc](https://github.com/advisories/GHSA-aaaa-bbbb-cccc)" in body
    assert "\\[link\\](http:\u200b//x.example/l)" in body           # the message is shown, escaped
    # Exactly the markers compose adds: none from the render itself.
    assert body.count("<!-- ") == 1 and body.startswith(P.MARKER)      # only the render's own marker
    assert len(body) <= P.MAX_BODY


@pytest.mark.parametrize("dependabot", [False, True])
def test_every_view_of_the_verdict_is_inert(tmp_path, config_dir, dependabot):
    v = _hostile(tmp_path, config_dir)
    api = FakeAPI()
    vp = tmp_path / "verdict.json"
    vp.write_text(json.dumps(v))
    summary = tmp_path / "sum.md"
    rep = tmp_path / "report.md"
    rep.write_text("report")
    code, body, posted = P.run(vp, HINTS, 5, "dependabot[bot]" if dependabot else "someone", "o/r",
                               env={**ENV, "GITHUB_STEP_SUMMARY": str(summary)}, api=api)
    assert posted.action == "created"
    posted_body = api.comments[-1]["body"]
    _assert_inert(posted_body)
    assert P.parse(posted_body).state is not None              # the next run still reads its own state
    _assert_inert(summary.read_text())
    md, notes = P.check_output(vp, HINTS, rep, env={**ENV, "GITHUB_STEP_SUMMARY": str(tmp_path / "v.md")}, api=api,
                               author="dependabot[bot]" if dependabot else "someone")
    _assert_inert(md)
    for n in notes:                                              # annotations stay one workflow command per line
        assert "\n" not in n and n.startswith("::")


def test_history_round_trip_keeps_hostile_text_inert(tmp_path, config_dir):
    """A second run re-reads the first comment: no hostile tag was written that parse() could split on."""
    v = _hostile(tmp_path, config_dir)
    api = FakeAPI()
    vp = tmp_path / "verdict.json"
    vp.write_text(json.dumps(v))
    for rid in ("7", "8"):
        env = {**ENV, "GITHUB_RUN_ID": rid}
        P.run(vp, HINTS, 5, "someone", "o/r", env=env, api=api)
    body = api.comments[-1]["body"]
    parsed = P.parse(body)
    assert body.count(P.HISTORY_TAG) == 1 and body.count(P.NOTES_TAG) <= 1 and len(parsed.entries) == 1
    assert body.count("<!-- harness-state ") == 1
    assert len(body) <= P.COMMENT_LIMIT


def test_the_report_and_job_summary_are_inert(tmp_path, config_dir):
    res, fdir = tmp_path / "res", tmp_path / "findings"
    fdir.mkdir()
    _all_pass(res, [i for i in PR_IDS + ["PR-03"] if i != "PR-02"])
    R.finish(res, "PR-02", "FAIL", "new_findings", 0, 1, new_findings=1, detail=_payload("detail"))
    (fdir / "PR-02.json").write_text(json.dumps([{k: _payload(k) for k in FIELDS}]))
    v = A.aggregate(res, config_dir, "pr-gate", "pull_request", {"code_security": True}, now=NOW,
                    repo_root=_baselines(config_dir), findings_dir=fdir)
    md = report.markdown(v)
    assert "x.example" in md                                      # shown as text...
    _assert_inert(md)                                             # ...never as a link or tag
    js = A.job_status(res, config_dir, "pr-gate", "pull_request", {"code_security": True}, ["PR-02"], repo_root=_baselines(config_dir),
                      findings_dir=fdir)
    _assert_inert(report.job_markdown(js, PAYLOAD))


def test_the_full_scan_summary_is_inert():
    row = {k: _payload(k) for k in ("area", "check", "rule", "package", "version", "message", "what_to_do", "check_name", "file")}
    row.update(area="Code", check="PR-02", severity="high", line=3, in_baseline=False, gate_mode="block")
    row["file"] = "src/<img src=x>.cs"
    statuses = {"PR-02": {"status": "FAIL", "reason": _payload("reason"), "detail": _payload("detail")}}
    summary, rep = fullscan.render({"groups": []}, [row], statuses, {"repo": PAYLOAD, "ref": PAYLOAD, "sha": "abc1234", "date": "d"},
                                   {"PR-02": _payload("name")}, {"PR-02": _payload("mode")})
    for text in (summary, rep):
        nc = re.sub(r"`[^`\n]*`", "``", text.replace("\\`", ""))
        assert not re.search(r"(?<!\\)\]\(", nc)
        assert not re.search(r"(?<!\\)!\[", nc)
        assert "<img" not in nc and "<script" not in nc and not re.search("@(?!\u200b)", nc)
        assert not re.search(r"(?i)\bhttps?://", nc)
        assert not re.search(r"<!--", nc)
        assert not re.search(r"<(?!/?(?:details|summary)\b)", nc)


def test_mdsafe_building_blocks():
    assert mdsafe.advisory_link("https://x.example/GHSA-aaaa-bbbb-cccc) **x**") == "[GHSA-aaaa-bbbb-cccc](https://github.com/advisories/GHSA-aaaa-bbbb-cccc)"
    assert mdsafe.advisory_link("see CVE-2024-12345 now") == "[CVE-2024-12345](https://nvd.nist.gov/vuln/detail/CVE-2024-12345)"
    assert mdsafe.advisory_link("GHSA-aaaa-bbbb-ccccc") == mdsafe.text("GHSA-aaaa-bbbb-ccccc", 120)   # not an id: text, no link
    assert not re.search(r"(?<!\\)\]\(", mdsafe.advisory_link("[x](http://y)"))
    assert mdsafe.safe_url("https://github.com/o/r/actions/runs/7") and not mdsafe.safe_url("https://x/a) [b](http://y")
    assert not mdsafe.safe_url("http://github.com/x") and not mdsafe.safe_url("https://x y")
    assert mdsafe.text("a\nb\tc") == "a b c" and mdsafe.text(None) == ""
    assert mdsafe.text("x" * 500, 20).endswith("...") and len(mdsafe.text("x" * 500, 20)) == 20
    assert "<" not in mdsafe.code("<!-- harness-history -->").replace("<\u200b", "")
    assert mdsafe.code("a`b|c") == "`a'b\\|c`"
    assert mdsafe.text("a\u202eb\x1b[31m") == "a b [31m".replace("[", "\\[")


def test_ordinary_text_stays_readable():
    assert mdsafe.text("Rule CA2100 (SQL) in Foo_Bar.cs: C# test_name") == "Rule CA2100 (SQL) in Foo_Bar.cs: C# test_name"
    assert mdsafe.code("src/Foo.cs:12") == "`src/Foo.cs:12`"


def _poisoned_verdict_object(tmp_path, config_dir):
    res, fdir = tmp_path / "res", tmp_path / "findings"
    fdir.mkdir()
    _all_pass(res, [i for i in PR_IDS + ["PR-03"] if i != "PR-02"])
    R.finish(res, "PR-02", "FAIL", "new_findings", 0, 1, new_findings=1, detail=_payload("detail"))
    (fdir / "PR-02.json").write_text(json.dumps([{k: _payload(k) for k in FIELDS}]))
    v = A.aggregate(res, config_dir, "pr-gate", "pull_request", {"code_security": True}, now=NOW,
                    repo_root=_baselines(config_dir), findings_dir=fdir)
    for r in v.rows:
        r.name, r.owner, r.mode, r.reason = _payload("name"), _payload("owner"), _payload("mode"), _payload("reason")
        if r.outcome != "PASS":
            r.detail = _payload("detail")
    v.errors = [_payload("error")]
    v.workflow, v.harness_version, v.commit, v.event, v.run_id, v.today = (_payload(k) for k in ("wf", "hv", "commit", "event", "run", "today"))
    v.warn_gates = [{"check_id": _payload("cid"), "mode": _payload("mode"), "days_left": _payload("left"), "owner": _payload("owner")}]
    v.expiring_soon = [{"id": _payload("id"), "check": _payload("check"), "finding": _payload("finding"), "expires": _payload("exp"),
                        "days_left": _payload("dl"), "owner": _payload("owner")}]
    v.unexpected = [_payload("unexpected")]
    v.upcoming_blocks = [{"check_id": _payload("cid"), "kind": "baseline", "name": _payload("n"), "date": _payload("d"), "days_left": 3, "findings": 0}]
    return v


def test_verdict_level_and_row_level_text_is_inert_in_the_report(tmp_path, config_dir):
    v = _poisoned_verdict_object(tmp_path, config_dir)
    md = report.markdown(v)
    assert "x.example" in md
    _assert_inert(md)
    js = A.job_status(tmp_path / "res", config_dir, "pr-gate", "pull_request", {"code_security": True}, ["PR-02"],
                      repo_root=_baselines(config_dir), findings_dir=tmp_path / "findings")
    for r in js.rows:
        r.name, r.detail, r.reason = _payload("name"), _payload("detail"), _payload("reason")
    js.errors = [_payload("error")]
    _assert_inert(report.job_markdown(js, _payload("job")))


def test_titles_modes_dates_and_errors_are_inert_in_the_comment(tmp_path, config_dir):
    v = _hostile(tmp_path, config_dir)
    # a warn gate so the warnings table (blocks-from dates) is drawn
    res = next(r for r in v["rows"] if r["outcome"] == "PASS" and r["check_id"] == "PR-04")
    res["outcome"] = "WARN"
    v["overall"] = "FAIL"
    v["warn_gates"] = [{"check_id": "PR-04", "mode": "warn", "flip_date": _payload("flip"), "days_left": _payload("left")}]
    body = P.render(v, _hints(), _ctx())
    assert "Warnings (" in body and "blocks from \\[link\\]" in body
    _assert_inert(body)
    assert "\\[error\\]" in body or "error" in body


def test_the_cap_holds_when_escaping_expands_every_field(tmp_path, config_dir):
    """Truncation runs before escaping and escaping lengthens ("&" becomes "&amp;"): the posted
    comment, with two runs of history, still fits GitHub's limit and keeps one history tag."""
    nasty = "&<[|`*_~@" * 40
    res, fdir = tmp_path / "res", tmp_path / "findings"
    fdir.mkdir()
    ids = ("PR-01", "PR-02", "PR-06", "PR-06-SEC", "PR-07", "PR-05")
    _all_pass(res, [i for i in PR_IDS + ["PR-03"] if i not in ids])
    for cid in ids:
        R.finish(res, cid, "FAIL", "new_findings", 0, 30, new_findings=30)
        (fdir / f"{cid}.json").write_text(json.dumps([{k: nasty[:300] for k in FIELDS} | {"line": i, "file": f"{i}" + nasty[:290]} for i in range(30)]))
    v = A.aggregate(res, config_dir, "pr-gate", "pull_request", {"code_security": True}, now=NOW,
                    repo_root=_baselines(config_dir), findings_dir=fdir)
    d = json.loads(json.dumps(asdict(v), default=str))
    vp = tmp_path / "verdict.json"
    vp.write_text(json.dumps(d))
    api = FakeAPI()
    for rid in ("7", "8", "9"):
        P.run(vp, HINTS, 5, "someone", "o/r", env={**ENV, "GITHUB_RUN_ID": rid}, api=api)
    body = api.comments[-1]["body"]
    assert len(body) <= P.COMMENT_LIMIT
    parsed = P.parse(body)
    assert parsed.state is not None and body.count(P.HISTORY_TAG) == 1
    assert len(P.render(d, _hints(), _ctx())) <= P.MAX_BODY
    _assert_inert(body, cut=True)


def test_docs_links_survive_when_the_repo_is_unknown():
    """doclinks gives a repo-relative path when the repo is unknown: the layout keeps both links."""
    v = {"overall": "PASS", "rows": [{"check_id": "PR-04", "outcome": "PASS", "name": "n", "mode": "block"}], "harness_source": "", "harness_version": ""}
    ctx = P.Context(run_url="")
    P._docs(ctx, v, "https://github.com", "")
    body = P.render(v, _hints(), ctx)
    assert "[how to read this](harness/docs/USING.md#reading-a-verdict-and-the-report)" in body
    ctx = P.Context(run_url=RUN)
    P._docs(ctx, v, "https://github.com", "o/r")
    body = P.render(dict(v, overall="FAIL", upcoming_blocks=[{"check_id": "PR-07", "kind": "baseline", "name": "n", "date": "2027-01-01", "days_left": 3, "findings": 0}]),
                    _hints(), ctx)
    assert "[how to read this](https://github.com/o/r/blob/HEAD/harness/docs/USING.md#reading-a-verdict-and-the-report)" in body
    assert "[rollout dates](https://github.com/o/r/blob/HEAD/harness/README.md#rollout-dates)" in body
