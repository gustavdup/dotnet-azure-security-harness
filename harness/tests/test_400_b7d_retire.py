"""4.0.0-beta.7 PR D (plan J5, J6): the D14 registry (harness/config/agent-added.yml) is retired with no read-only
release. What it did now lives here:

- a graduated check's window is `warn_until` in harness/config/checks.d/<ID>.yml (the registry);
- a graduated rule's window is harness/config/rules.d/<ID>.yml (backlog findings of the rule warn until the date,
  new findings block, as D14's rule windows did);
- the extra python scan's hold is a scan-holds.yml entry with `where: harness` and the same end date (2027-02-17);
  an agent's new scan job has no hold;
- an agent change that adds to core (a new checks.yml entry, a new Semgrep rule id, a new custom Checkov check id, a
  licence addition) is refused: a new check or rule is a beta check under harness/beta/.

Every synthetic id, rule and file here is made up for the test."""
from __future__ import annotations

import json
from datetime import date, datetime, timezone
from pathlib import Path

import pytest
import yaml

from harnesslib import aggregate as A
from harnesslib import botpr, estate, scanholds, scanners
from harnesslib import policy as P
from harnesslib import result as R

HARNESS = Path(__file__).resolve().parents[1]
LIB = HARNESS / "lib" / "harnesslib"
ADDED, DATE = date(2026, 12, 23), date(2027, 2, 17)
PY_KEY = ".github/workflows/code-scan-extra.yml:scan"
PY_CAT = PY_KEY + "/language:python"

PR_IDS = ["PR-01", "PR-01-CA", "PR-01-MED", "PR-02", "PR-02-HX", "PR-04", "PR-04-KEYS", "PR-05", "PR-06", "PR-06-SEC", "PR-07",
          "PR-07-BASICAUTH", "PR-07-DOCKER", "PR-09", "WF-01", "WF-02", "HX-SUPPRESS", "HX-SELFTEST", "HX-ACTIONLINT",
          "PR-01-JS", "PR-10", "PR-11", "HX-BOTPR"]


# ---------------------------------------------------------------- helpers (other test files import these)


def _verdict(tmp_path, config_dir, now):
    for cid in PR_IDS:
        if not (tmp_path / "res" / f"{cid}.result").exists():
            R.finish(tmp_path / "res", cid, "PASS", "ok", 1, 1)
    root = config_dir.parent.parent
    for b in ((yaml.safe_load((config_dir / "rollout.yml").read_text()) or {}).get("baselines") or {}).values():
        (root / b["file"]).parent.mkdir(parents=True, exist_ok=True)
        (root / b["file"]).write_text("{}")
    return A.aggregate(tmp_path / "res", config_dir, "pr-gate", "pull_request", {}, now=now, repo_root=root)


def _alert(n, key=PY_KEY, cat=PY_CAT, created="2026-12-23T08:04:33Z"):
    return {"number": n, "created_at": created, "rule": {"id": "py/x", "security_severity_level": "high"},
            "most_recent_instance": {"analysis_key": key, "category": cat}}


def _est07(alerts, now, windows):
    def gh_get(path):
        if "code-scanning/alerts?state=open" in path:
            return 200, alerts
        return 200, []
    return estate.github_alerts(gh_get, "o/r", {"code_security": True}, now, {}, set(), gh_pages=None,
                                scan_windows=windows, today=now.date())


# ---------------------------------------------------------------- the retired file


def test_the_retired_file_is_gone_and_its_module_too():
    assert not (HARNESS / "config" / "agent-added.yml").exists()
    assert not (LIB / "agentadded.py").exists()


@pytest.mark.parametrize("link", [False, True])
def test_an_agent_added_file_is_a_configuration_error(tmp_path, config_dir, link):
    f = config_dir / P.RETIRED_AGENT_ADDED
    if link:
        f.symlink_to(config_dir / "checks.yml")
    else:
        f.write_text("version: 1\nchecks: []\nrules: []\nscans: []\n")
    with pytest.raises(P.PolicyError, match="retired") as e:
        P.load_registry(config_dir / "checks.yml")
    assert "warn_until" in str(e.value) and "rules.d" in str(e.value) and "scan-holds.yml" in str(e.value)
    v = _verdict(tmp_path, config_dir, datetime(2027, 1, 10, 10, tzinfo=timezone.utc))
    assert v.overall == "CONFIG_ERROR" and "retired" in " ".join(v.errors)


def test_no_module_reads_the_retired_file_or_imports_its_module():
    hits = []
    for f in sorted(LIB.rglob("*.py")):
        t = f.read_text(encoding="utf-8")
        if "import agentadded" in t or "agentadded as" in t or "from .agentadded" in t:
            hits.append(f.name)
    assert hits == [], hits


# The modules that read harness/config/checks.yml with their own YAML reader rather than policy.load_registry.
# Each one either needs the raw file (the registry loader itself, the sentinel's and the guard's comparison of a
# base and a head file, the check table builder that writes CHECKS.md from the whole registry, the person's
# graduate command) or reads keys the registry loader does not keep. A reader of check ids or check fields that
# is not here uses load_registry, so it sees the core fragments too (review of #371, S4).
RAW_READERS = {"policy.py", "weaken.py", "botpr.py", "checktable.py", "graduate.py", "paths.py", "agentsmd.py",
               "notify.py", "orgaccess.py", "prcomment.py", "report.py", "result.py", "aggregate.py", "__main__.py",
               "betarun.py", "roles.py", "backlog_report.py"}


def test_check_id_readers_use_the_registry_loader():
    for name in ("fullscan.py", "selfimprove/detect_dependabot.py", "selfimprove/detect_errors.py"):
        t = (LIB / name).read_text(encoding="utf-8")
        assert "load_registry" in t, name
    assert "load_registry" in (HARNESS / "setup-guide" / "inventory.py").read_text(encoding="utf-8")
    seen = {f.name for f in LIB.rglob("*.py") if "checks.yml" in f.read_text(encoding="utf-8")}
    assert seen - RAW_READERS - {"fullscan.py", "detect_dependabot.py", "detect_errors.py"} == set(), \
        "a new module names checks.yml: read it with policy.load_registry, or add it to RAW_READERS with the reason"


CORE = {"id": "PR-77-EXAMPLE", "workflow": "pr-gate", "name": "Example core check", "owner": "[Dev lead]",
        "card": "vulnerable-dependency", "job": "semgrep", "mode": "light", "title": "Example core check",
        "protects": "An example", "tool": "harness", "group": "Code", "internal": False}


def test_the_check_id_readers_see_a_core_fragment(config_dir, monkeypatch):
    from harnesslib import fullscan
    from harnesslib.selfimprove import detect_dependabot, detect_errors
    (config_dir / P.CORE_FRAGMENTS).mkdir()
    (config_dir / P.CORE_FRAGMENTS / "PR-77-EXAMPLE.yml").write_text(yaml.safe_dump(CORE, sort_keys=False))
    assert fullscan._check_names(config_dir)["PR-77-EXAMPLE"] == "Example core check"   # noqa: SLF001
    assert detect_errors._cards(config_dir.parent)["PR-77-EXAMPLE"] == "vulnerable-dependency"   # noqa: SLF001
    from harnesslib import paths
    monkeypatch.setattr(paths, "home", lambda: config_dir.parent)
    assert "PR-77-EXAMPLE" in detect_dependabot._default_security_checks()   # noqa: SLF001


# ---------------------------------------------------------------- the scan hold moved to scan-holds.yml


def test_the_python_hold_keeps_its_end_date_in_the_harness_repo_only():
    holds = scanholds.load_central(HARNESS / "config")
    (py,) = [h for h in holds.holds if h.category == PY_CAT]
    assert (py.where, py.start, py.until) == ("harness", ADDED, DATE)
    assert holds.until(PY_CAT, date(2027, 2, 10), ADDED, central=True) == DATE
    assert holds.until(PY_CAT, date(2027, 2, 17), ADDED, central=True) is None
    assert holds.until(PY_CAT, date(2027, 2, 10), ADDED, central=False) is None     # a product repo: no hold
    assert holds.until(PY_CAT, date(2027, 2, 10), date(2026, 12, 22), central=True) is None   # older alert


def test_est07_holds_the_python_alerts_until_the_date_then_fails():
    w = scanholds.Windows(scanholds.load_central(HARNESS / "config"), central=True)
    o = _est07([_alert(1), _alert(2)], datetime(2027, 2, 10, tzinfo=timezone.utc), w)
    assert o.status == "PASS", o
    assert "held until 2027-02-17" in o.detail and "in 7 days (2027-02-17) its 2 open" in o.detail
    o = _est07([_alert(1), _alert(2)], datetime(2027, 2, 17, 1, tzinfo=timezone.utc), w)
    assert o.status == "FAIL" and "code scanning #1 high" in o.detail


def test_est07_other_alerts_keep_their_deadlines_and_a_product_repo_holds_nothing():
    now = datetime(2027, 2, 10, tzinfo=timezone.utc)
    w = scanholds.Windows(scanholds.load_central(HARNESS / "config"), central=True)
    for key, cat in ((".github/workflows/codeql.yml:analyze", "/language:csharp"),
                     (".github/workflows/code-scan-extra.yml:other", ".github/workflows/code-scan-extra.yml:other/language:python"),
                     ("dynamic/github-code-scanning/codeql:analyze", "/language:python")):
        assert _est07([_alert(3, key=key, cat=cat)], now, w).status == "FAIL", cat
    product = scanholds.Windows(scanholds.load_central(HARNESS / "config"), central=False)
    assert _est07([_alert(4)], now, product).status == "FAIL"


def test_a_workflow_category_needs_where_harness(tmp_path):
    (tmp_path / scanholds.FILE_NAME).write_text(f"version: 1\nholds:\n  - {{category: '{PY_CAT}', start: 2026-12-23}}\n")
    with pytest.raises(P.PolicyError):
        scanholds.load_central(tmp_path)
    (tmp_path / scanholds.FILE_NAME).write_text(
        f"version: 1\nholds:\n  - {{category: '{PY_CAT}', start: 2026-12-23, where: harness}}\n")
    assert scanholds.load_central(tmp_path).holds[0].where == "harness"


# ---------------------------------------------------------------- graduated rule windows (harness/config/rules.d)


def _window(folder: Path, wid="B-NEW-RULE", **kw) -> Path:
    name = kw.pop("name", wid)
    doc = {"id": wid, "check": "PR-05", "added": "2026-12-23", "issue": 400, "warn_until": "2027-02-17",
           "rules": ["harness-abp-new"], **kw}
    doc = {k: v for k, v in doc.items() if v is not None}
    (folder / P.RULE_WINDOWS).mkdir(parents=True, exist_ok=True)
    f = folder / P.RULE_WINDOWS / f"{name}.yml"
    f.write_text(yaml.safe_dump(doc, sort_keys=False))
    return f


def test_no_rule_window_ships():
    assert P.load_rule_windows(HARNESS / "config").windows == []


def test_a_rule_window_loads_and_gives_its_rules_until_the_date(tmp_path):
    _window(tmp_path)
    _window(tmp_path, "B-CK", check="PR-07", rules=["HX_NEW"], warn_until="2027-01-31")
    w = P.load_rule_windows(tmp_path, date(2027, 1, 5))
    assert w.rule_windows(scanners.SEMGREP_CHECKS, date(2027, 1, 5)) == {("PR-05", "harness-abp-new"): DATE}
    assert w.rule_windows("PR-07", date(2027, 1, 5)) == {("PR-07", "HX_NEW"): date(2027, 1, 31)}
    assert w.rule_windows("PR-07", date(2027, 1, 31)) == {}
    assert w.rule_windows(scanners.SEMGREP_CHECKS, DATE) == {}


@pytest.mark.parametrize("kw, text", [
    ({"extra": 1}, "unknown key"),
    ({"id": "b_bad"}, "id is the graduated"),
    ({"name": "OTHER"}, "named after its id"),
    ({"check": "PR-01"}, "check must be"),
    ({"added": None}, "added is required"),
    ({"issue": "x"}, "issue must be"),
    ({"warn_until": "2027-06-01"}, "more than 90 days after added"),
    ({"rules": []}, "rules is the list"),
    ({"rules": ["rules.harness-x"]}, "Semgrep rule id"),
    ({"check": "PR-07", "rules": ["harness-x"]}, "Checkov check id"),
])
def test_a_bad_rule_window_is_a_configuration_error(tmp_path, kw, text):
    _window(tmp_path, **kw)
    with pytest.raises(P.PolicyError, match=text):
        P.load_rule_windows(tmp_path)


def test_rule_windows_refuse_twins_and_dates_against_the_clock(tmp_path):
    _window(tmp_path)
    _window(tmp_path, "B-TWO")
    with pytest.raises(P.PolicyError, match="already in"):
        P.load_rule_windows(tmp_path)
    (tmp_path / P.RULE_WINDOWS / "B-TWO.yml").unlink()
    _window(tmp_path, "b-new-rule-x", name="b-new-rule-x", rules=["harness-other"])
    assert len(P.load_rule_windows(tmp_path).windows) == 2
    (tmp_path / P.RULE_WINDOWS / "b-new-rule-x.yml").unlink()
    with pytest.raises(P.PolicyError, match="days ahead"):
        P.load_rule_windows(tmp_path, date(2026, 11, 1))     # 2027-02-17 is more than 90 days ahead
    with pytest.raises(P.PolicyError, match="in the future"):
        P.load_rule_windows(tmp_path, date(2026, 12, 1))


def test_rule_windows_are_agent_locked_and_never_covered_by_a_go_ahead():
    from harnesslib import agentpaths, weaken
    rel = "harness/config/rules.d/B-NEW-RULE.yml"
    assert agentpaths.locked_by(rel)
    assert weaken.is_rule_window(rel) and not weaken.rule_covers(rel)


A_REASON = scanners.WINDOW_REASON


def test_window_reason_and_via_names():
    assert A_REASON == "rule_window" and scanners.RULE_WINDOW_VIA == A.RULE_WINDOW_VIA == "rule-window"


def test_window_only_fail_warns_even_for_a_locked_check():
    r = R.Result("PR-02-HX", "FAIL", A_REASON, 0, 1, extra={"WINDOW_FINDINGS": "2"})
    assert A._classify(r, None, P.Gate("PR-02-HX", "block"), date(2027, 1, 5), {}) == ("WARN", A_REASON)   # noqa: SLF001


def test_window_plus_new_finding_blocks():
    r = R.Result("PR-05", "FAIL", "new_findings", 0, 1, new_findings=1, extra={"WINDOW_FINDINGS": "2"})
    assert A._classify(r, None, P.Gate("PR-05", "block-new"), date(2027, 1, 5), {})[0] == "BLOCK"   # noqa: SLF001


def _semgrep_report(tmp_path, rule="harness-abp-new"):
    p = tmp_path / "semgrep.json"
    p.write_text(json.dumps({"results": [{"check_id": f"rules.{rule}", "path": "src/A.cs", "start": {"line": 3},
                                          "extra": {"lines": "x()", "message": "m"}}],
                             "errors": [], "paths": {"scanned": ["src/A.cs"]}}))
    return p


def test_semgrep_window_rule_full_scan_warns_diff_aware_blocks(tmp_path):
    _window(tmp_path / "cfg")
    win = P.load_rule_windows(tmp_path / "cfg").rule_windows(scanners.SEMGREP_CHECKS, date(2027, 1, 5))
    rep = _semgrep_report(tmp_path)
    o = scanners.parse_semgrep(rep, False, set(), set(), today=date(2027, 1, 5), windows=win)["PR-05"]
    assert (o.status, o.reason, o.new_findings, o.window_findings) == ("FAIL", A_REASON, 0, 1)
    assert o.findings[0]["via"] == "rule-window" and o.findings[0]["blocks_from"] == "2027-02-17"
    o = scanners.parse_semgrep(rep, True, set(), set(), today=date(2027, 1, 5), windows=win)["PR-05"]
    assert (o.new_findings, o.window_findings) == (1, 0)


def test_checkov_window_rule_unchanged_file_warns_changed_file_blocks(tmp_path):
    p = tmp_path / "checkov.json"
    p.write_text(json.dumps({"summary": {"passed": 1, "parsing_errors": 0},
                             "results": {"failed_checks": [{"check_id": "HX_NEW", "file_path": "/main.bicep", "resource": "r",
                                                            "file_line_range": [1, 2], "check_name": "n"}]}}))
    o = scanners.parse_checkov(p, scan_dir="infra", windows={"HX_NEW": DATE}, changed={"src/x.cs"})
    assert (o.status, o.reason, o.new_findings, o.window_findings) == ("FAIL", A_REASON, 0, 1)
    o = scanners.parse_checkov(p, scan_dir="infra", windows={"HX_NEW": DATE}, changed={"infra/main.bicep"})
    assert (o.reason, o.new_findings, o.window_findings) == ("new_findings", 1, 0)


def test_blocks_soon_lists_a_graduated_rule():
    pending = [{"blocks_from": "2027-02-17", "via": A.RULE_WINDOW_VIA, "check_id": "PR-05", "rule": "harness-abp-new"}] * 2
    out = A.window_announcements(pending, date(2027, 1, 5))
    assert out == [{"kind": "rule-window", "check_id": "PR-05", "name": "graduated rule harness-abp-new",
                    "rule": "harness-abp-new", "date": "2027-02-17", "days_left": 43, "findings": 2,
                    "what": "existing findings", "owner": "[Dev lead]"}]
    assert "harness-abp-new" in A.upcoming_text(out[0]) and "graduated from the beta group" in A.upcoming_text(out[0])
    assert A.window_announcements(pending, DATE) == []


# ---------------------------------------------------------------- an agent change that adds to core


def _trees(tmp_path, base: dict, head: dict):
    b, h = tmp_path / "base", tmp_path / "head"
    for root, files in ((b, base), (h, head)):
        for rel, text in files.items():
            (root / rel).parent.mkdir(parents=True, exist_ok=True)
            (root / rel).write_text(text)
    return sorted(set(base) | set(head)), b, h


SG = "harness/github/pr-gate/PR-02-semgrep/rules/made-up.yml"
SG_BASE = "rules:\n  - id: harness-made-up-a\n    message: m\n    severity: ERROR\n    languages: [csharp]\n    pattern: x()\n"
CK = "harness/github/pr-gate/PR-07-checkov/custom-checks/MadeUp.py"
CK_BASE = ('from checkov.common.models.enums import CheckResult\n\n\nclass MadeUp:\n    def __init__(self):\n'
           '        super().__init__(name="n", id="HX_MADE_UP", categories=[], supported_resources=[])\n')


def test_a_new_rule_id_in_a_core_rule_file_is_refused(tmp_path):
    head = SG_BASE + SG_BASE.split("rules:\n", 1)[1].replace("harness-made-up-a", "harness-made-up-b")
    ch, b, h = _trees(tmp_path, {SG: SG_BASE}, {SG: head})
    out = botpr.core_addition_problems(ch, b, h)
    assert [r for r, _d in out] == ["outside_category"] and "new rule harness-made-up-b" in out[0][1], out
    assert botpr.NEW_CHECK_IS_BETA in out[0][1]
    ch, b, h = _trees(tmp_path / "same", {SG: SG_BASE}, {SG: SG_BASE.replace("pattern: x()", "pattern: y()")})
    assert botpr.core_addition_problems(ch, b, h) == []


def test_a_new_custom_checkov_check_is_refused(tmp_path):
    new = "harness/github/pr-gate/PR-07-checkov/custom-checks/MadeUpTwo.py"
    ch, b, h = _trees(tmp_path, {CK: CK_BASE}, {CK: CK_BASE, new: CK_BASE.replace("HX_MADE_UP", "HX_MADE_UP_TWO")})
    out = botpr.core_addition_problems(ch, b, h)
    assert len(out) == 1 and "new custom check HX_MADE_UP_TWO" in out[0][1], out


def test_a_new_checks_yml_entry_is_refused(tmp_path):
    rel = "harness/config/checks.yml"
    base = (HARNESS / "config" / "checks.yml").read_text(encoding="utf-8")
    anchor = "      - { id: PR-02-HX,"
    assert anchor in base
    head = base.replace(anchor, '      - { id: PR-98, name: "Made up", owner: "[Dev lead]", card: code-finding, '
                                'job: semgrep }\n' + anchor, 1)
    ch, b, h = _trees(tmp_path, {rel: base}, {rel: head})
    out = botpr.core_addition_problems(ch, b, h)
    assert len(out) == 1 and "new check PR-98" in out[0][1], out


def test_a_licence_addition_is_refused_and_beta_paths_are_left_alone(tmp_path):
    rel = "harness/config/licences.yml"
    base = (HARNESS / "config" / rel.rsplit("/", 1)[1]).read_text(encoding="utf-8")
    ch, b, h = _trees(tmp_path, {rel: base}, {rel: base + "# made up\nextra: []\n"})
    out = botpr.core_addition_problems(ch, b, h)
    assert any("licence list" in d for _r, d in out), out
    beta = "harness/beta/rules/semgrep/B-X/x.yml"
    ch, b, h = _trees(tmp_path / "beta", {}, {beta: SG_BASE})
    assert botpr.core_addition_problems(ch, b, h) == []


def test_the_extension_points_no_longer_name_the_registry_or_the_retired_file():
    assert "harness/config/checks.yml" not in botpr.EXTENSION_POINTS
    assert "harness/config/agent-added.yml" not in botpr.EXTENSION_POINTS


def test_a_harness_hold_names_a_job_whose_category_is_the_language_it_analyses():
    """What SEC7-2 and SEC9-4 guarded, for the hold that is left: the held category is one job and one language,
    and that job analyses exactly what its matrix says, so no other scan's alerts can carry the category."""
    import re
    for h in scanholds.load_central(HARNESS / "config").holds:
        m = re.fullmatch(r"(\.github/workflows/[^:]+):([^/]+)/language:(.+)", h.category)
        if h.where != "harness" or not m:
            continue
        job = yaml.safe_load((HARNESS.parent / m.group(1)).read_text(encoding="utf-8"))["jobs"][m.group(2)]
        matrix = job["strategy"]["matrix"]
        assert set(matrix) == {"language"} and m.group(3) in matrix["language"], h.category
        inits = [s for s in job["steps"] if str(s.get("uses", "")).lower().startswith("github/codeql-action/init@")]
        assert len(inits) == 1 and inits[0]["with"]["languages"] == "${{ matrix.language }}", h.category
        assert not any("category" in (s.get("with") or {}) for s in job["steps"]), h.category


def test_an_agent_may_not_give_an_added_scan_a_category():
    """The other half: an agent's added analyze step takes no input at all, and no upload step is listed."""
    from harnesslib import agentworkflows
    cfg = agentworkflows.load_actions()
    entries = {e["uses"]: e for e in cfg["actions"]} if isinstance(cfg.get("actions"), list) else cfg["actions"]
    assert not any("upload-sarif" in u for u in entries)
    assert not entries["github/codeql-action/analyze"]["inputs"]


def test_a_locked_rule_is_never_windowed_whatever_the_windows_say(tmp_path):
    """SEC7-1 at run time (its test went with the D14 file): a locked community rule's finding blocks even when a
    window names it."""
    import json
    locked = scanners.LockedRules(rules={"community-made-up-sqli": date(2000, 1, 1)}, classes={})
    report = tmp_path / "s.json"
    report.write_text(json.dumps({"results": [{"check_id": "community.lang.made.up.community-made-up-sqli",
                                               "path": "src/a.cs", "start": {"line": 3}, "extra": {"lines": "x"}}],
                                  "errors": [], "paths": {"scanned": ["src/a.cs"]}}))
    outs = scanners.parse_semgrep(report, False, set(), set(), locked=locked, today=date(2027, 1, 4),
                                  windows={("PR-02-HX", "community-made-up-sqli"): date(2027, 2, 22)})
    assert outs["PR-02-HX"].reason == "new_findings" and not outs["PR-02-HX"].window_findings
