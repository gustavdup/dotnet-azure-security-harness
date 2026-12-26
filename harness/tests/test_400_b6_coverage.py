"""4.0.0-beta.6 coverage follow-ups (#308, #310 and the sentinel corpus).

1. coverage-exclusions.yml entries may name the areas they apply to (`areas:`): infrastructure and
   entry-point join build-scope and ecosystem. An entry without `areas:` keeps build-scope and ecosystem.
2. The shipped list excludes the Checkov canary (infrastructure) and the sentinel scan corpus
   (entry-point), and nothing else of harness/azure or the basic-auth snippet.
3. code-scan-extra.yml scans the workflows with CodeQL `actions`. Its first run found no alerts, so it has
   no hold: its alerts count for EST-07 at once (the python entry of agent-added.yml is unchanged).
4. PR-07 in the harness repo also reads Checkov reports of the harness's own Bicep (harness/azure and
   the basic-auth snippet): findings and files Checkov cannot parse warn until a fixed date, unless the
   pull request adds or changes the file (then they block at once).
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
from datetime import date
from pathlib import Path

import pytest
import yaml

from harnesslib import agentadded
from harnesslib import app as appcfg
from harnesslib import coverage as cov
from harnesslib import policy, scanners
from harnesslib.policy import PolicyError

HARNESS = Path(__file__).resolve().parents[1]
ROOT = HARNESS.parent
HX = "acme/harness"


def _w(root: Path, rel: str, text: str = "x\n") -> Path:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text)
    return p


def _home(tmp_path: Path, exclusions: str | None = None) -> Path:
    home = tmp_path / "hx" / "harness"
    (home / "config").mkdir(parents=True)
    shutil.copy(HARNESS / "config" / cov.CAPABILITIES_FILE, home / "config" / cov.CAPABILITIES_FILE)
    if exclusions is not None:
        _w(home, f"config/{cov.EXCLUSIONS_FILE}", exclusions)
    return home


def _repo(tmp_path: Path) -> Path:
    """Bicep in three folders (no scan reads any), and a controller no test names in a corpus folder."""
    repo = tmp_path / "app"
    _w(repo, "App.sln", 'Project("{FAE04EC0-301F-11D3-BF4B-00C04F79EFBC}") = "Api", "src\\Api\\Api.csproj", "{1}"\n')
    _w(repo, "src/Api/Api.csproj", "<Project />\n")
    _w(repo, "deploy/main.bicep", "param a string\n")
    _w(repo, "kit/canary/public.bicep", "param a string\n")
    _w(repo, "kit/corpus/Corpus.csproj", "<Project />\n")
    _w(repo, "kit/corpus/OrdersAppService.cs", "public class OrdersAppService { }\n")
    _w(repo, ".harness/app.yml", "version: 1\nsolution: App.sln\n")
    return repo


def _inv(repo: Path, home: Path, central: bool = True):
    app = appcfg.load(repo, config_dir=repo / ".harness")
    return cov.inventory(repo, home, app, harness_repo=HX, central=central)


def _gap(rep, area: str):
    return [g for g in rep.gaps if g.area == area]


AREAS_EXCL = """version: 1
harness_repo:
  - path: "kit/canary/**"
    why: "a deliberate canary"
    areas: [infrastructure]
  - path: "kit/corpus/**"
    why: "scan test input"
    areas: [entry-point]
"""


# ------------------------------------------------------------------ 1. areas per entry


def test_an_entry_with_areas_leaves_its_paths_out_of_those_areas_in_the_harness_repo(tmp_path):
    home, repo = _home(tmp_path, AREAS_EXCL), _repo(tmp_path)
    central = _inv(repo, home, central=True)
    infra = _gap(central, "infrastructure")
    assert len(infra) == 1 and infra[0].paths == ["deploy/main.bicep"] and infra[0].count == 1
    assert _gap(central, "entry-point") == []
    # A product repo: the harness's list never applies.
    product = _inv(repo, home, central=False)
    assert sorted(_gap(product, "infrastructure")[0].paths) == ["deploy/main.bicep", "kit/canary/public.bicep"]
    assert [g.paths for g in _gap(product, "entry-point")] == [["kit/corpus/OrdersAppService.cs"]]


def test_an_entry_without_areas_keeps_build_scope_and_ecosystem_only(tmp_path):
    home = _home(tmp_path, 'version: 1\nharness_repo:\n  - path: "kit/**"\n    why: "x"\n')
    rep = _inv(_repo(tmp_path), home)
    assert "kit/canary/public.bicep" in _gap(rep, "infrastructure")[0].paths
    assert [g.paths for g in _gap(rep, "entry-point")] == [["kit/corpus/OrdersAppService.cs"]]
    assert [(e.path, e.areas) for e in cov.load_exclusion_entries(home)] == [("kit/**", ("build-scope", "ecosystem"))]


def test_areas_apply_only_to_their_area(tmp_path):
    home = _home(tmp_path, 'version: 1\nharness_repo:\n  - path: "kit/**"\n    why: "x"\n    areas: [entry-point]\n')
    rep = _inv(_repo(tmp_path), home)
    assert "kit/canary/public.bicep" in _gap(rep, "infrastructure")[0].paths
    assert _gap(rep, "entry-point") == []


def test_every_infrastructure_file_excluded_leaves_no_gap(tmp_path):
    home = _home(tmp_path, 'version: 1\nharness_repo:\n  - path: "**/*.bicep"\n    why: "x"\n    areas: [infrastructure]\n')
    assert _gap(_inv(_repo(tmp_path), home), "infrastructure") == []


@pytest.mark.parametrize("areas, why", [
    ("[language]", "areas must"), ("[pipeline]", "areas must"), ("[]", "areas must"), ("infrastructure", "areas must"),
    ("[infrastructure, infrastructure]", "listed twice"), ("[1]", "areas must"),
])
def test_bad_areas_are_refused(tmp_path, areas, why):
    home = _home(tmp_path, f'version: 1\nharness_repo:\n  - path: "kit/**"\n    why: "x"\n    areas: {areas}\n')
    with pytest.raises(PolicyError, match=why):
        cov.load_exclusions(home)


def test_load_exclusions_still_lists_every_pattern(tmp_path):
    assert cov.load_exclusions(_home(tmp_path, AREAS_EXCL)) == ["kit/canary/**", "kit/corpus/**"]


# ------------------------------------------------------------------ 2. the shipped list


def _shipped(area: str) -> list[str]:
    return [e.path for e in cov.load_exclusion_entries(HARNESS) if area in e.areas]


def test_the_shipped_list_excludes_the_canary_and_the_sentinel_corpus_only():
    infra, entry = _shipped("infrastructure"), _shipped("entry-point")
    canary = "harness/github/pr-gate/PR-07-checkov/canary/public-blob.bicep"
    assert any(cov.glob_match(canary, p) for p in infra)
    assert any(cov.glob_match("harness/validate/sentinel/scan-corpus/semgrep/AbpAuthorization.cs", p) for p in entry)
    for kept in ("harness/azure/core/results.bicep", "harness/azure/selfimprove/foundry.bicep",
                 "harness/github/pr-gate/PR-07-BASICAUTH-basic-auth-publishing/disable-basic-auth.bicep",
                 "fixture-app/infra/main.bicep"):
        assert not any(cov.glob_match(kept, p) for p in infra), kept
    # The existing entries keep their meaning.
    assert "harness/templates/**" in _shipped("build-scope") and "harness/templates/**" not in infra


# ------------------------------------------------------------------ 3. CodeQL actions (#310)

EXTRA = ".github/workflows/code-scan-extra.yml"


def test_code_scan_extra_scans_the_workflows_with_codeql_actions():
    wf = yaml.safe_load((ROOT / EXTRA).read_text())
    assert wf["jobs"]["scan"]["strategy"]["matrix"]["language"] == ["python", "actions"]
    assert {lang for _w, lang in agentadded.scans_of((ROOT / EXTRA).read_text(), EXTRA)} == {"python", "actions"}


def test_the_actions_alerts_are_not_held_and_the_python_hold_is_unchanged():
    reg = agentadded.load_central(HARNESS / "config")
    (p,) = reg.of("scans")
    assert (p.workflow, p.languages, p.added, p.backlog_blocks_from, p.issue) == (
        EXTRA, ("python",), date(2026, 12, 23), date(2027, 2, 17), 270)
    # At run time, with this checkout's workflows: adding actions to the matrix suspends nothing, the python
    # alerts stay held until their date, and an actions alert counts at once.
    held = agentadded.unshared_scans(reg, ROOT)
    assert held.suspended == []
    key = f"{EXTRA}:scan"
    assert held.scan_until(key, f"{key}/language:python", date(2026, 12, 27)) == date(2027, 2, 17)
    assert held.scan_until(key, f"{key}/language:actions", date(2026, 12, 27)) is None


def test_scan_holds_yml_is_not_the_mechanism_for_this_workflow():
    """scan-holds.yml holds only the harness's own category (harness-codeql/<language>), and a category input in
    code-scan-extra.yml would suspend its registry entries (SEC9-4): nothing holds the actions alerts."""
    from harnesslib import scanholds
    cats = {h.category for h in scanholds.load_central(HARNESS / "config").holds}
    assert not any(c.endswith("/actions") for c in cats)
    assert "category" not in (ROOT / EXTRA).read_text().split("jobs:", 1)[1]


# ------------------------------------------------------------------ 4. the harness's own Bicep under PR-07 (#308)

UNTIL = scanners.HARNESS_IAC_UNTIL
BEFORE = date(2026, 12, 27)


def _report(tmp_path: Path, name: str, data) -> Path:
    p = tmp_path / name
    p.write_text(json.dumps(data))
    return p


def _azure(tmp_path: Path, failed=True, parse=True, skipped=False) -> Path:
    res = {"passed_checks": [{"check_id": "CKV_AZURE_131", "file_path": "/notify/notify.bicep", "resource": "p"}],
           "failed_checks": [], "skipped_checks": [],
           "parsing_errors": ["/repo/harness/azure/estate/vpn.bicep"] if parse else []}
    if failed:
        res["failed_checks"].append({"check_id": "CKV_AZURE_134", "check_name": "public network access",
                                     "file_path": "/selfimprove/foundry.bicep", "resource": "accounts.account",
                                     "file_line_range": [12, 30]})
    if skipped:
        res["skipped_checks"].append({"check_id": "CKV_AZURE_1", "file_path": "/core/results.bicep", "resource": "r",
                                      "file_line_range": [3, 4]})
    return _report(tmp_path, "azure.json", {"check_type": "bicep", "results": res,
                                            "summary": {"passed": 1, "failed": int(failed), "parsing_errors": int(parse),
                                                        "resource_count": 9}})


SNIPPET = "harness/github/pr-gate/PR-07-BASICAUTH-basic-auth-publishing/disable-basic-auth.bicep"
CUSTOM = "/harness/github/pr-gate/PR-07-checkov/custom-checks"


def _snippet(tmp_path: Path) -> Path:
    # Checkov's summary-only output: the file was read, no check applies to its resources.
    return _report(tmp_path, "snippet.json", {"passed": 0, "failed": 0, "skipped": 0, "parsing_errors": 0,
                                              "resource_count": 0, "checkov_version": "3.4.15"})


def _scan(tmp_path, today=BEFORE, changed=None, suppressions=(), **kw):
    return scanners.harness_iac([(_azure(tmp_path, **kw), "harness/azure"), (_snippet(tmp_path), "")],
                                suppressions=list(suppressions), changed=changed, today=today)


def test_before_the_date_findings_and_unparsed_files_warn(tmp_path):
    h = _scan(tmp_path)
    assert h.error == "" and h.new == []
    assert sorted(f["file"] for f in h.found) == ["harness/azure/estate/vpn.bicep", "harness/azure/selfimprove/foundry.bicep"]
    assert len(h.window) == 2 and all(UNTIL.isoformat() in f["message"] for f in h.found)
    # Dated for "Blocks soon" with their own via (not a PR-02-HX locked rule, not an agent-added rule).
    assert all(f["blocks_from"] == UNTIL.isoformat() and f["via"] == scanners.HARNESS_IAC_VIA for f in h.found)
    o = scanners.with_harness_iac(scanners.Outcome("PASS", "ok", 1, 1), h)
    assert (o.status, o.reason, o.new_findings, o.backlog_findings, o.window_findings) == (
        "FAIL", scanners.HARNESS_IAC_WINDOW_REASON, 0, 0, 2)


def test_a_finding_in_a_file_the_pull_request_changes_is_new(tmp_path):
    h = _scan(tmp_path, changed={"harness/azure/selfimprove/foundry.bicep", "harness/azure/estate/vpn.bicep"})
    assert len(h.new) == 2 and h.window == []
    assert any("CKV_AZURE_134" in x for x in h.new) and any(scanners.HARNESS_IAC_PARSE in x for x in h.new)
    o = scanners.with_harness_iac(scanners.Outcome("PASS", "ok", 1, 1), h)
    assert (o.status, o.reason, o.new_findings, o.window_findings) == ("FAIL", "new_findings", 2, 0)


def test_a_file_checkov_cannot_parse_blocks_when_the_pull_request_changes_it(tmp_path):
    """Review S2: an added or edited harness Bicep file Checkov cannot read blocks like a finding in it; an
    unchanged one warns until the date."""
    h = _scan(tmp_path, failed=False, changed={"harness/azure/estate/vpn.bicep"})
    assert h.new == [f"{scanners.HARNESS_IAC_PARSE} harness/azure/estate/vpn.bicep"] and h.window == []
    h = _scan(tmp_path, failed=False, changed={"harness/azure/core/other.bicep"})
    assert h.new == [] and len(h.window) == 1


def test_a_summary_only_parse_error_blocks_when_a_file_under_the_folder_changes(tmp_path):
    rep = _report(tmp_path, "s.json", {"passed": 0, "failed": 0, "parsing_errors": 1, "resource_count": 0})
    run = lambda changed: scanners.harness_iac([(rep, "harness/azure")], [], changed, BEFORE)
    assert len(run(None).window) == 1
    assert len(run({"harness/azure/x/new.bicep"}).new) == 1
    assert len(run({"harness/lib/x.py"}).window) == 1


@pytest.mark.parametrize("data", [[], {}, [1, "x"], {"check_type": "bicep"}, "text"])
def test_a_report_of_an_unknown_shape_is_an_error_not_clean(tmp_path, data):
    h = scanners.harness_iac([(_report(tmp_path, "u.json", data), "")], [], None, BEFORE)
    assert "not a Checkov report" in h.error
    o = scanners.with_harness_iac(scanners.Outcome("PASS", "ok", 1, 1), h)
    assert (o.status, o.reason) == ("ERROR", "harness_iac_report_unreadable")


def test_from_the_date_everything_counts_as_new(tmp_path):
    h = _scan(tmp_path, today=UNTIL)
    assert len(h.new) == 2 and h.window == []


def test_a_pr07_suppression_covers_a_harness_template_finding(tmp_path):
    from harnesslib.policy import Suppression
    s = Suppression(id="S-1", check="PR-07", finding="CKV_AZURE_134", reason="x", owner="o", approved_by="a",
                    expires=date(2027, 6, 1))
    h = _scan(tmp_path, suppressions=[s], parse=False)
    assert h.new == [] and h.window == [] and h.suppressed


def test_a_checkov_skip_comment_is_a_finding(tmp_path):
    h = _scan(tmp_path, failed=False, parse=False, skipped=True, changed={"harness/azure/core/results.bicep"})
    assert len(h.new) == 1 and "skipped without a suppression" in h.new[0]


def test_a_missing_report_or_an_empty_folder_run_is_an_error(tmp_path):
    h = scanners.harness_iac([(tmp_path / "none.json", "harness/azure")], suppressions=[], changed=None, today=BEFORE)
    assert "unreadable" in h.error
    empty = _report(tmp_path, "e.json", {"passed": 0, "failed": 0, "skipped": 0, "parsing_errors": 0, "resource_count": 0})
    h = scanners.harness_iac([(empty, "harness/azure")], suppressions=[], changed=None, today=BEFORE)
    assert "nothing" in h.error
    o = scanners.with_harness_iac(scanners.Outcome("PASS", "ok", 1, 1), h)
    assert o.status == "ERROR" and o.reason == "harness_iac_report_unreadable"


def test_merging_never_softens_pr07(tmp_path):
    h = _scan(tmp_path)
    err = scanners.with_harness_iac(scanners.Outcome("ERROR", "checkov_parsing_errors", detail="x"), h)
    assert err.status == "ERROR" and err.reason == "checkov_parsing_errors"
    # A FAIL with no counts (blocks under block-new) must not turn into a window-only warning.
    bare = scanners.with_harness_iac(scanners.Outcome("FAIL", "restore_failed", 0, 1), h)
    assert bare.new_findings >= 1 and bare.window_findings == 2
    new = scanners.with_harness_iac(scanners.Outcome("FAIL", "new_findings", 0, 1, new_findings=3, findings=[{"file": "a"}]), h)
    assert (new.new_findings, new.window_findings, len(new.findings)) == (3, 2, 3)
    clean = scanners.harness_iac([(_snippet(tmp_path), "")], suppressions=[], changed=None, today=BEFORE)
    assert scanners.with_harness_iac(scanners.Outcome("PASS", "ok", 1, 1), clean).status == "PASS"


@pytest.mark.parametrize("today, changed, outcome", [
    (BEFORE, None, "WARN"),                                                   # no file changed: warns
    (BEFORE, {"harness/github/pr-gate/PR-07-checkov/README.md"}, "WARN"),    # an unrelated change: warns
    (BEFORE, {"harness/azure/estate/vpn.bicep"}, "BLOCK"),                    # an unparsable file edited: blocks
    (BEFORE, {"harness/azure/selfimprove/foundry.bicep"}, "BLOCK"),          # the file with the finding edited
    (UNTIL, None, "BLOCK"),                                                   # from the date
])
def test_the_verdict_warns_before_the_date_unless_the_change_touches_the_finding(tmp_path, config_dir, today, changed, outcome):
    import sys
    from datetime import datetime, timezone
    from harnesslib import result as R
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from test_400_b4_agent_added import _verdict
    o = scanners.with_harness_iac(scanners.Outcome("PASS", "ok", 1, 1), _scan(tmp_path, today=today, changed=changed))
    R.start(tmp_path / "res", "PR-07")
    R.finish(tmp_path / "res", "PR-07", **o.finish_kwargs())
    now = datetime(today.year, today.month, today.day, 10, tzinfo=timezone.utc)
    v = _verdict(tmp_path, config_dir, now)
    assert next(r for r in v.rows if r.check_id == "PR-07").outcome == outcome
    from harnesslib import aggregate as A
    R.write_findings(tmp_path / "fd", "PR-07", o.findings)
    v = A.aggregate(tmp_path / "res", config_dir, "pr-gate", "pull_request", {}, now=now,
                    repo_root=config_dir.parent.parent, findings_dir=tmp_path / "fd")
    # Review S3: the date is in "Blocks soon" while findings wait for it; never as PR-02-HX.
    soon = [u for u in v.upcoming_blocks if u.get("kind") == "harness-template"]
    waiting = (today < UNTIL) and len(o.findings) > o.new_findings
    assert [(u["check_id"], u["date"]) for u in soon] == ([("PR-07", UNTIL.isoformat())] if waiting else [])
    assert not any(u["check_id"] == "PR-02-HX" for u in v.upcoming_blocks)


def test_the_blocks_soon_line_for_the_harness_templates():
    from harnesslib import aggregate as A
    assert A.HARNESS_TEMPLATE_VIA == scanners.HARNESS_IAC_VIA
    pending = [{"check_id": "PR-07", "blocks_from": "2027-02-20", "via": scanners.HARNESS_IAC_VIA, "rule": r}
               for r in ("CKV_AZURE_134", scanners.HARNESS_IAC_PARSE, scanners.HARNESS_IAC_PARSE)]
    (u,) = A.window_announcements(pending, BEFORE)
    assert (u["kind"], u["date"], u["findings"]) == ("harness-template", "2027-02-20", 3)
    text = A.upcoming_text(u)
    assert "PR-07 starts to block its 3 existing findings in the harness's own Bicep" in text and "2027-02-20" in text
    assert A.locked_announcements([], BEFORE) == []


def _steps(wf: str, job: str) -> list:
    return yaml.safe_load((ROOT / ".github/workflows" / wf).read_text())["jobs"][job]["steps"]


@pytest.mark.parametrize("wf", ["pr-gate.yml", "full-scan.yml"])
def test_the_iac_job_scans_the_harness_bicep_in_the_harness_repo_only(wf):
    steps = _steps(wf, "iac")
    scan = [s for s in steps if "harness/azure" in str(s.get("run", "")) and "docker run" in str(s.get("run", ""))]
    assert len(scan) == 1, wf
    s = scan[0]
    assert "env.HARNESS_CENTRAL == '1'" in s["if"]
    run = s["run"]
    assert '-d harness/azure' in run and f"-f {SNIPPET}" in run and run.count("--network none") == 2
    assert "--framework bicep" in run and "$CHECKOV_IMAGE" in run
    # Both reports are always passed: parse-checkov reads them in the harness repo only, and there a missing
    # report (the scan step failed) is a PR-07 ERROR, never a silent skip.
    record = next(x for x in steps if x.get("name") == "Record PR-07")
    assert '--harness-report "$RUNNER_TEMP/checkov/harness-azure.json:harness/azure"' in record["run"]
    assert '--harness-report "$RUNNER_TEMP/checkov/harness-snippet.json:"' in record["run"]


def test_parse_checkov_reads_the_harness_reports_only_in_the_harness_repo(tmp_path, monkeypatch):
    from harnesslib import __main__ as M
    monkeypatch.setattr(M.paths, "is_central", lambda: False)
    assert M._harness_iac_reports([f"{tmp_path}/a.json:harness/azure"]) == []
    monkeypatch.setattr(M.paths, "is_central", lambda: True)
    assert M._harness_iac_reports([f"{tmp_path}/a.json:harness/azure", f"{tmp_path}/b.json:"]) == [
        (Path(f"{tmp_path}/a.json"), "harness/azure"), (Path(f"{tmp_path}/b.json"), "")]
    assert M._harness_iac_reports(None) == [] and M._harness_iac_reports([]) == []


def test_the_harness_repo_has_no_bicep_workflow_or_entry_point_gap():
    app = appcfg.load(ROOT)
    rep = cov.inventory(ROOT, HARNESS, app, harness_repo="", central=True)
    assert [g.identity for g in rep.gaps if g.area in ("infrastructure", "pipeline", "entry-point")] == []


# ------------------------------------------------------------------ review S4: the bot guard knows the areas


CANARY = "harness/github/pr-gate/PR-07-checkov/canary/public-blob.bicep"
CORPUS = "harness/validate/sentinel/scan-corpus"


def test_an_agent_cannot_add_infrastructure_or_entry_point_sources_where_coverage_does_not_look():
    from harnesslib import botpr
    f = lambda rel, head="x", base=None, harness=True: botpr.excluded_manifest_problem(rel, base, head, harness, HARNESS)
    # The canary is excluded from the infrastructure area: a Bicep file added there is refused.
    assert "infrastructure file" in f(CANARY, "resource s 'x' = {}\n")
    # The scan corpus is excluded from the entry-point area: a C# (or VB, F#) source added there is refused.
    for ext in (".cs", ".vb", ".fs"):
        assert "entry-point area" in f(f"{CORPUS}/Api/NewController{ext}", "class NewController {}")
    # What the entry's areas leave read stays allowed: a non-source file in the corpus, a Bicep file there
    # (infrastructure still reads the corpus), an edit of an existing file, a product repo, a path outside.
    assert f(f"{CORPUS}/notes.txt") == ""
    assert f(f"{CORPUS}/main.bicep", "resource s 'x' = {}\n") == ""
    assert f(f"{CORPUS}/Api/Old.cs", "class Old { int x; }", base="class Old {}") == ""
    assert f(f"{CORPUS}/Api/New.cs", harness=False) == ""
    assert f("harness/azure/new.bicep", "resource s 'x' = {}\n") == ""
    # Manifests stay refused under any entry.
    assert "manifest" in f(f"{CORPUS}/New/New.csproj", "<Project />")


def test_the_guard_and_the_inventory_agree_on_what_is_infrastructure():
    caps = cov.load_capabilities(HARNESS)
    text = (ROOT / CANARY).read_text()
    assert cov.infrastructure_types(CANARY, text, caps) == cov.infrastructure_types(CANARY, lambda: text, caps) != []
    assert cov.infrastructure_types("a/readme.md", "x", caps) == []


# ------------------------------------------------------------------ 4b. the gate's two scans of the harness Bicep stay at zero
# (Docker, skipped unless the pinned Checkov image is already here; never pulls). The static half is
# test_400_b6_coverage_bicep.py.


def _checkov_image() -> str:
    line = (HARNESS / "images" / "checkov" / "Dockerfile").read_text().splitlines()[0]
    m = re.fullmatch(r"FROM\s+(\S+@sha256:[0-9a-f]{64})\s*", line)
    assert m, line
    return m.group(1)


def _docker_ok() -> bool:
    """Docker runs and the pinned Checkov image is already here: no pull."""
    if not shutil.which("docker"):
        return False
    try:
        if subprocess.run(["docker", "info"], capture_output=True, timeout=60).returncode != 0:
            return False
        return subprocess.run(["docker", "image", "inspect", _checkov_image()], capture_output=True,
                              timeout=60).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def _checkov(target: list[str], out: Path) -> Path:
    # As the pr-gate iac step: offline, read-only checkout, the custom checks, soft fail, JSON.
    p = subprocess.run(["docker", "run", "--rm", "--pull", "never", "--network", "none", "-v", f"{ROOT}:/repo:ro",
                        "-v", f"{HARNESS}:/harness:ro", "-w", "/repo", _checkov_image(), *target, "--framework",
                        "bicep", "--external-checks-dir", CUSTOM, "--compact", "--soft-fail", "-o", "json"],
                       capture_output=True, text=True, timeout=900)
    assert p.returncode == 0, p.stderr[-400:]
    out.write_text(p.stdout)
    return out


@pytest.mark.skipif(not _docker_ok(), reason="no Docker (the pinned Checkov image)")
def test_the_gate_scans_of_the_harness_bicep_find_nothing(tmp_path):
    azure = _checkov(["-d", "harness/azure"], tmp_path / "harness-azure.json")
    snippet = _checkov(["-f", SNIPPET], tmp_path / "harness-snippet.json")
    runs = json.loads(azure.read_text())
    runs = runs if isinstance(runs, list) else [runs]
    assert [r.get("results", {}).get("parsing_errors") for r in runs if r.get("results", {}).get("parsing_errors")] == []
    sup = policy.load_suppressions(ROOT / ".harness" / "suppressions.yml", date.today())
    h = scanners.harness_iac([(azure, "harness/azure"), (snippet, "")], sup.active, None, date.today())
    assert (h.error, h.new, h.window) == ("", [], [])
    assert h.suppressed == ["CKV_AZURE_134 (EX-HARNESS-001)"]
