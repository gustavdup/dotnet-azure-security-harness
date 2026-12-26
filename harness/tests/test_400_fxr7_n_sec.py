"""4.0.0 beta.4 review round 7 (SEC, FIX7-4, FIX7-10): the agent-added window and its neighbours.

SEC7-1: a rule or check id counts as added by an agent only when it is nowhere in the base tree (every
rule file, custom check and locked rule the scanners load, compared on the last dotted part Semgrep
reports under); a collision, a repeat, an id in a comment or an id of the wrong shape never gets a window.
SEC7-2: an added code scanning job must scan exactly what its matrix says (the alert category) and only
languages no base workflow scans, so no existing scan's alert can fall under a new hold.
SEC7-3: paths are compared in one form (infra_dir: . included). SEC7-4: no stranded recovery while a run
on the task branch is still going (a re-run keeps its id and creation time). SEC7-5: missed secrets
count against their own cap only (test_400_l_missed_secret.py). SEC7-6: missed_secrets.enabled: false
skips the job before its token is minted. FIX7-4: an entry's added never moves.
Every synthetic repo, language id and rule here is made up for the test."""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

import pytest
import yaml

from harnesslib import agentadded as AA
from harnesslib import aggregate as A
from harnesslib import botpr, scanners

HARNESS = Path(__file__).resolve().parents[1]
ROOT = HARNESS.parent
sys.path.insert(0, str(HARNESS / "validate" / "plants"))

TODAY = datetime.now(timezone.utc).date()
D56 = TODAY + timedelta(days=56)
REG = "harness/config/agent-added.yml"
CK = "harness/github/pr-gate/PR-07-checkov/custom-checks/"
SG = "harness/github/pr-gate/PR-02-semgrep/rules/"
AB = "harness/github/pr-gate/PR-05-abp-guard/rules/"
LOCKED = "harness/config/locked-rules.yml"

BASE_REG = "version: 1\nchecks:\nrules:\nscans:\n"
BASE_SG = """rules:
  - id: harness-made-up-sql
    languages: [csharp]
    severity: ERROR
    message: m
    pattern: Foo($X)
"""
BASE_AB = BASE_SG.replace("harness-made-up-sql", "harness-abp-made-up-auth")
BASE_CK = '''from checkov.common.models.enums import CheckResult


class MadeUp:
    def __init__(self):
        super().__init__(name="made up", id="HX_MADE_UP_1", categories=(), supported_resources=())

    def scan_resource_conf(self, conf):
        return CheckResult.PASSED
'''
BASE_LOCKED = """version: 1
steps:
  1:
    enforce_from: 2027-02-01
    classes:
      sql-injection:
        - community.lang.made.up.community-made-up-sqli
"""
BASE = {REG: BASE_REG, SG + "base.yml": BASE_SG, AB + "base.yml": BASE_AB, CK + "MadeUp.py": BASE_CK,
        CK + "__init__.py": "", LOCKED: BASE_LOCKED}


def rule_file(rid: str) -> str:
    return BASE_SG.replace("harness-made-up-sql", rid).replace("Foo($X)", "NEVER_MATCHES_42($X)")


def entry(check, rule):
    return f"  - {{ check: {check}, rule: {rule}, added: {TODAY}, backlog_blocks_from: {D56} }}\n"


def reg_with(*entries):
    return BASE_REG.replace("rules:\n", "rules:\n" + "".join(entries), 1)


def write(root: Path, files: dict) -> None:
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)


def problems(tmp_path, head_files: dict, base=None, shape="botpr", today=TODAY):
    """agentadded.change_problems in the two shapes it is called in. botpr (HX-BOTPR): base_root holds
    only the changed files at the base, head_root the full head checkout, no tree_root. guard (the push
    guard): base_root and head_root hold only the changed files, tree_root the full base checkout."""
    base = dict(BASE if base is None else base)
    full_head = {**base, **head_files}
    changed = sorted(head_files)
    b, h, t = tmp_path / "b", tmp_path / "h", tmp_path / "t"
    write(b, {r: base[r] for r in changed if r in base})
    if shape == "botpr":    # HX-BOTPR's base tree also holds every base workflow (botpr._base_workflows)
        write(b, {r: x for r, x in base.items() if r.startswith(".github/workflows/")})
    if shape == "botpr":
        write(h, full_head)
        return AA.change_problems(changed, b, h, today)
    write(h, head_files)
    write(t, base)
    return AA.change_problems(changed, b, h, today, tree_root=t)


def refused(fails) -> bool:
    return any("window_added" in d or "check_weakened" == r for r, d in fails)


SHAPES = pytest.mark.parametrize("shape", ["botpr", "guard"])


# ---------------------------------------------------------------- SEC7-1: added only when nowhere in the base


@SHAPES
def test_a_genuinely_new_rule_and_check_still_get_their_window(tmp_path, shape):
    new_ck = BASE_CK.replace("MadeUp", "MadeUpTwo").replace("HX_MADE_UP_1", "HX_MADE_UP_2")
    fails = problems(tmp_path, {SG + "new.yml": rule_file("harness-made-up-new"), CK + "MadeUpTwo.py": new_ck,
                                REG: reg_with(entry("PR-02-HX", "harness-made-up-new"), entry("PR-07", "HX_MADE_UP_2"))},
                     shape=shape)
    assert fails == []


@SHAPES
def test_checkov_id_in_a_comment_of_a_new_file_is_not_an_added_check(tmp_path, shape):
    notes = '"""Shared notes."""\n# the made-up rule keeps id = "HX_MADE_UP_1"\n'
    for rel in (CK + "notes.py", CK + "util/notes.py"):
        fails = problems(tmp_path / rel.replace("/", "_"), {rel: notes, REG: reg_with(entry("PR-07", "HX_MADE_UP_1"))},
                         shape=shape)
        assert any("HX_MADE_UP_1 of PR-07: not added by this change" in d for _r, d in fails), fails


@SHAPES
def test_a_new_checkov_class_reusing_an_existing_id_is_refused(tmp_path, shape):
    dup = BASE_CK.replace("MadeUp", "Copy")
    fails = problems(tmp_path, {CK + "Copy.py": dup, REG: reg_with(entry("PR-07", "HX_MADE_UP_1"))}, shape=shape)
    assert any("HX_MADE_UP_1 already exists" in d for _r, d in fails), fails


@SHAPES
@pytest.mark.parametrize("where,rid,check", [(SG, "harness-made-up-sql", "PR-02-HX"),
                                             (AB, "harness-abp-made-up-auth", "PR-05")])
def test_a_new_rule_file_repeating_an_existing_rule_id_is_refused(tmp_path, shape, where, rid, check):
    fails = problems(tmp_path, {where + "extra.yml": rule_file(rid), REG: reg_with(entry(check, rid))}, shape=shape)
    assert any(f"rule id {rid} already exists" in d for _r, d in fails), fails
    assert any("not added by this change" in d for _r, d in fails)


@SHAPES
def test_a_new_rule_named_like_a_locked_or_community_rule_is_refused(tmp_path, shape):
    fails = problems(tmp_path, {SG + "extra.yml": rule_file("community-made-up-sqli"),
                                REG: reg_with(entry("PR-02", "community-made-up-sqli"))}, shape=shape)
    assert any("already exists" in d for _r, d in fails), fails
    # a plain name (any community pack could hold it; the packs are fetched live) is refused by shape
    fails = problems(tmp_path / "2", {SG + "extra.yml": rule_file("plain-made-up-name"),
                                      REG: reg_with(entry("PR-02", "plain-made-up-name"))}, shape=shape)
    assert any("must be harness-<name>" in d for _r, d in fails), fails
    # a dotted id would be windowed under a different name than Semgrep reports
    fails = problems(tmp_path / "3", {SG + "extra.yml": rule_file("harness.made.up"),
                                      REG: reg_with(entry("PR-02", "harness.made.up"))}, shape=shape)
    assert refused(fails)


def test_a_locked_rule_never_gets_a_window_even_from_a_registry_entry(tmp_path):
    fails = problems(tmp_path, {REG: reg_with(entry("PR-02-HX", "community-made-up-sqli"))})
    assert refused(fails)
    # and at run time, whatever the registry says, a locked rule's finding is not windowed
    locked = scanners.LockedRules(rules={"community-made-up-sqli": date(2000, 1, 1)}, classes={})
    report = tmp_path / "s.json"
    report.write_text(json.dumps({"results": [{"check_id": "community.lang.made.up.community-made-up-sqli",
                                               "path": "src/a.cs", "start": {"line": 3}, "extra": {"lines": "x"}}],
                                  "errors": [], "paths": {"scanned": ["src/a.cs"]}}))
    outs = scanners.parse_semgrep(report, False, set(), set(), locked=locked, today=TODAY,
                                  windows={("PR-02-HX", "community-made-up-sqli"): D56})
    assert outs["PR-02-HX"].reason == "new_findings" and not outs["PR-02-HX"].window_findings


def test_the_same_new_id_in_two_new_files_is_refused(tmp_path):
    fails = problems(tmp_path, {SG + "a.yml": rule_file("harness-made-up-twice"), AB + "b.yml": rule_file("harness-made-up-twice"),
                                REG: reg_with(entry("PR-02-HX", "harness-made-up-twice"))})
    assert any("is also added in" in d for _r, d in fails), fails


def test_a_new_custom_check_in_a_subfolder_or_with_a_non_hx_id_is_refused(tmp_path):
    sub = BASE_CK.replace("MadeUp", "Deep").replace("HX_MADE_UP_1", "HX_MADE_UP_9")
    fails = problems(tmp_path, {CK + "deep/Deep.py": sub, REG: reg_with(entry("PR-07", "HX_MADE_UP_9"))})
    assert any("custom-checks folder itself" in d for _r, d in fails), fails
    ckv = BASE_CK.replace("MadeUp", "Shadow").replace("HX_MADE_UP_1", "CKV_MADE_UP_1")
    fails = problems(tmp_path / "2", {CK + "Shadow.py": ckv})
    assert any("must be HX_<NAME>" in d for _r, d in fails), fails
    fails = problems(tmp_path / "3", {CK + "Broken.py": "def (:\n"})
    assert any("does not parse" in d for _r, d in fails), fails


def test_checkov_ids_are_read_from_the_python_syntax():
    ids, bad = AA._checkov_ids('# id = "HX_A"\n"""id="HX_B" """\nclass C:\n    id = "HX_C"\n'
                               'def f(): return g(id="HX_D")\n')
    assert ids == {"HX_C", "HX_D"} and bad == []


def test_the_real_base_tree_holds_the_shipped_ids():
    """On the harness repo itself (case on disk: PR-07-checkov; agentpaths.norm is lower case)."""
    ids = AA.base_rule_ids([], None, ROOT, None)
    assert set(scanners.custom_check_ids(ROOT / scanners.CHECKOV_CUSTOM_DIR)) <= ids["checkov"]
    assert "harness-efcore-raw-sql-concatenation" in ids["semgrep"]
    assert "csharp-sqli" in ids["locked"]


def test_the_guard_refuses_the_comment_trick_end_to_end(tmp_path):
    repo = tmp_path / "repo"
    write(repo, BASE)
    git = ["git", "-c", "user.name=t", "-c", "user.email=t@t"]
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    subprocess.run([*git, "-C", str(repo), "add", "-A"], check=True)
    subprocess.run([*git, "-C", str(repo), "commit", "-qm", "base"], check=True)
    write(repo, {CK + "notes.py": '# id = "HX_MADE_UP_1"\n', REG: reg_with(entry("PR-07", "HX_MADE_UP_1"))})
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    raw = subprocess.run(["git", "-C", str(repo), "diff", "--cached", "--binary", "--full-index", "--no-renames", "HEAD"],
                         capture_output=True, check=True).stdout
    subprocess.run(["git", "-C", str(repo), "reset", "-q", "--hard", "HEAD"], check=True)
    subprocess.run(["git", "-C", str(repo), "clean", "-qfd"], check=True)
    patch = tmp_path / "p.patch"
    patch.write_bytes(raw)
    v = botpr.guard_patch(repo, patch, "new-gate", True, True, ("code-scanning", "additive"), ())
    assert not v.ok and any("not added by this change" in d for d in v.details), v.details


# ---------------------------------------------------------------- SEC7-2: an added scan job proves its category

WF = ".github/workflows/scan-more.yml"
OTHER = ".github/workflows/person-scan.yml"
INIT = "github/codeql-action/init@" + "a" * 40
ANALYZE = "github/codeql-action/analyze@" + "a" * 40


def job(jid, matrix_lang, init_lang, extra=""):
    return f"""  {jid}:
    runs-on: ubuntu-24.04
    strategy:
      matrix:
        language: [{matrix_lang}]{extra}
    steps:
      - uses: {INIT}
        with:
          languages: {init_lang}
      - uses: {ANALYZE}
"""


def wf(*jobs):
    return "name: scan more\non: push\njobs:\n" + "".join(jobs)


SCAN_BASE = {WF: wf(job("scan", "lang-a", "${{ matrix.language }}")), OTHER: wf(job("own", "lang-p", "${{ matrix.language }}")),
             REG: BASE_REG}


def scan_entry(*langs):
    return BASE_REG + f"  - {{ workflow: {WF}, languages: [{', '.join(langs)}], added: {TODAY}, backlog_blocks_from: {D56} }}\n"


def scan_problems(tmp_path, head_wf, langs=("lang-n",), shape="botpr"):
    return problems(tmp_path, {WF: head_wf, REG: scan_entry(*langs)}, base=SCAN_BASE, shape=shape)


@SHAPES
def test_an_honest_new_scan_job_gets_its_window(tmp_path, shape):
    assert scan_problems(tmp_path, SCAN_BASE[WF] + job("more", "lang-n", "${{ matrix.language }}"), shape=shape) == []


@SHAPES
def test_a_job_whose_matrix_differs_from_what_it_analyses_is_refused(tmp_path, shape):
    # the matrix (the alert category) says lang-n while the init analyses lang-a, which job scan covers
    fails = scan_problems(tmp_path, SCAN_BASE[WF] + job("more", "lang-n", "${{ matrix.language }}")
                          + job("again", "lang-n", "lang-a"), shape=shape)
    assert any("exactly ${{ matrix.language }}" in d for _r, d in fails), fails
    assert any("which a base workflow already scans" in d for _r, d in fails)
    fails = scan_problems(tmp_path / "2", SCAN_BASE[WF] + job("again", "lang-n", "lang-n, lang-a"), shape=shape)
    assert refused(fails)


def test_a_job_scanning_what_another_base_workflow_scans_is_refused(tmp_path):
    fails = scan_problems(tmp_path, SCAN_BASE[WF] + job("more", "lang-p", "${{ matrix.language }}"), langs=("lang-p",))
    assert any("lang-p, which a base workflow already scans" in d for _r, d in fails), fails


def test_a_job_with_extra_matrix_keys_or_a_category_input_is_refused(tmp_path):
    fails = scan_problems(tmp_path, SCAN_BASE[WF] + job("more", "lang-n", "${{ matrix.language }}", "\n        os: [x]"))
    assert any("single key language" in d for _r, d in fails), fails
    cat = SCAN_BASE[WF] + job("more", "lang-n", "${{ matrix.language }}").replace(
        f"      - uses: {ANALYZE}\n", f"      - uses: {ANALYZE}\n        with:\n          category: /language:lang-a\n")
    fails = scan_problems(tmp_path / "2", cat)
    assert any("category input" in d for _r, d in fails), fails


def test_the_shipped_scan_job_still_passes_the_job_rule():
    text = (ROOT / ".github/workflows/code-scan-extra.yml").read_text()
    assert AA.scan_job_problems(".github/workflows/code-scan-extra.yml", None, text, set()) == []


# ---------------------------------------------------------------- SEC7-3: one path form


@pytest.mark.parametrize("scan_dir,file_path,changed", [
    (".", "/main.bicep", {"main.bicep"}), ("./", "/main.bicep", {"./main.bicep"}),
    ("./infra", "/main.bicep", {"infra/main.bicep"}), ("infra", "/deploy//main.bicep", {"infra/deploy/main.bicep"})])
def test_checkov_window_compares_normalised_paths(tmp_path, scan_dir, file_path, changed):
    ck = {"summary": {"passed": 1, "failed": 1, "parsing_errors": 0}, "results": {"failed_checks": [
        {"check_id": "HX_NEW", "file_path": file_path, "resource": "r", "file_line_range": [3, 9], "check_name": "n"}]}}
    p = tmp_path / "ck.json"
    p.write_text(json.dumps(ck))
    o = scanners.parse_checkov(p, baseline_keys=set(), scan_dir=scan_dir, windows={"HX_NEW": D56}, changed=changed)
    assert (o.reason, o.new_findings, o.window_findings) == ("new_findings", 1, 0)


def test_split_strips_a_prefix_not_characters():
    new, backlog = AA.split([{"file": ".github/workflows/a.yml"}, {"file": "./src/a.cs"}], {".github/workflows/a.yml", "src/a.cs"})
    assert len(new) == 2 and backlog == []
    assert scanners.repo_path("./a//b/../c") == "a/c" and scanners.repo_path(".") == ""


# ---------------------------------------------------------------- SEC7-4 and the same-run guard (FIX7-10)


def _k():
    import si_c1_world as W
    import c1_actions  # noqa: E402  (on the path once si_c1_world is imported)
    return W, c1_actions


def _si_run(w, event="issues"):
    W, c1 = _k()
    run = c1.add_run(w.fake, W.REPO, "f" * 40, "main", None, path=".github/workflows/self-improve.yml", event=event)
    w.env["GITHUB_RUN_ID"] = str(run["id"])
    return str(run["id"])


def _finish(w, rid):
    w.r["actions"]["runs"][rid].update(status="completed", conclusion="success")


def test_a_gate_rerun_in_progress_is_never_called_stranded():
    """k1 (review round 7): the AI review passes while a person re-runs the gate (same run id, same
    created_at); a label by a triager must not stop the live task."""
    from harnesslib.selfimprove import controller, names
    W, _ = _k()
    w = W.World({"triager": "triage"})
    n = w.task_issue()
    w.label(n, names.LABEL_GO_AHEAD)
    w.fake.tick(60)
    a = _si_run(w)
    assert controller.decide(w.step(), n)["start"] == "yes"
    w.fake.tick(60)
    pr = w.agent_pr(n)
    g = w.gate(pr, "success")
    w.fake.tick(60)
    _finish(w, a)
    b = _si_run(w, "workflow_run")
    assert controller.judge(w.step(), g["id"])["next"] == "review"
    w.fake.tick(120)
    w.r["actions"]["runs"][str(g["id"])].update(status="in_progress", conclusion=None, run_attempt=2)
    controller.apply_review(w.step(), n, {"verdict": "pass", "findings": []})
    w.fake.tick(60)
    _finish(w, b)
    w.fake.tick(60)
    w.label(n, names.LABEL_RAISE_ATTEMPTS, by="triager")
    _si_run(w)
    out = controller.decide(w.step(), n)
    assert out["start"] == "no" and not out.get("stop_reason") and out["why"] == "already started"
    assert names.LABEL_WORKING in w.labels(n) and names.LABEL_NEEDS_HUMAN not in w.labels(n)
    # a completed re-run that started after the record counts as work after it too
    w.r["actions"]["runs"][str(g["id"])].update(status="completed", conclusion="success",
                                                run_started_at=w.r["actions"]["runs"][str(g["id"])].get("updated_at"))
    assert controller.decide(w.step(), n)["why"] == "already started"


def test_the_run_that_started_the_work_is_never_its_own_stranded_run():
    from harnesslib.selfimprove import controller, names
    W, _ = _k()
    w = W.World()
    n = w.task_issue()
    w.label(n, names.LABEL_GO_AHEAD)
    w.fake.tick(60)
    a = _si_run(w)
    assert controller.decide(w.step(), n)["start"] == "yes"
    w.fake.tick(60)
    _finish(w, a)                       # completed, and this step runs as that same run
    w.env["GITHUB_RUN_ID"] = a
    out = controller.decide(w.step(), n)
    assert out["why"] == "already started" and names.LABEL_WORKING in w.labels(n)


# ---------------------------------------------------------------- SEC7-6 and _git_env (FIX7-10)


def test_missed_secrets_off_skips_the_job_before_the_token():
    doc = yaml.safe_load((ROOT / ".github/workflows/self-improve.yml").read_text())
    assert doc["jobs"]["si-switch"]["outputs"]["missed_secrets"] == "${{ steps.switch.outputs.missed_secrets }}"
    assert "needs.si-switch.outputs.missed_secrets == 'on'" in doc["jobs"]["si-secret-alerts"]["if"]


def test_switch_prints_the_missed_secrets_switch(tmp_path, monkeypatch):
    from harnesslib.selfimprove import cli, config
    out = tmp_path / "gh_out"
    monkeypatch.setenv("GITHUB_OUTPUT", str(out))
    f = tmp_path / "self-improve.yml"
    f.write_text("missed_secrets: { enabled: false }\n")
    monkeypatch.setattr(cli, "_settings", lambda: config.load(f))
    assert cli.cmd_switch(type("A", (), {"github_output": True, "live": False})) == 0
    assert "missed_secrets=off" in out.read_text()


def test_collect_when_switched_off_reads_nothing(tmp_path, monkeypatch):
    from harnesslib.selfimprove import cli, config, gh
    from harnesslib.selfimprove import detect_secrets as S
    f = tmp_path / "self-improve.yml"
    f.write_text("missed_secrets: { enabled: false }\n")
    monkeypatch.setattr(cli, "_settings", lambda: config.load(f))
    monkeypatch.setenv("HARNESS_SI_APP_ID", "1")
    monkeypatch.setenv(gh.TOKEN_ENV, "t")
    monkeypatch.setattr(gh, "client", lambda *a, **k: pytest.fail("no API client when switched off"))
    a = type("A", (), {"out": str(tmp_path / "f.json"), "commits": str(tmp_path / "c.txt"), "app_token_outcome": "success"})
    assert S.cmd_collect(a) == 0
    assert json.loads((tmp_path / "f.json").read_text())["status"] == "off" and (tmp_path / "c.txt").read_text() == ""


def test_git_children_of_the_detector_get_no_token(monkeypatch):
    from harnesslib.selfimprove import detect_secrets as S
    from harnesslib.selfimprove import gh
    for k in (gh.TOKEN_ENV, "GH_TOKEN", "GITHUB_TOKEN"):
        monkeypatch.setenv(k, "secret-value")
    seen = []
    monkeypatch.setattr(S.subprocess, "run", lambda *a, **k: seen.append(k.get("env")) or
                        type("P", (), {"returncode": 1, "stdout": "", "stderr": ""})())
    S._has_commit("a" * 40)
    assert seen and seen[0] is not None
    assert not ({gh.TOKEN_ENV, "GH_TOKEN", "GITHUB_TOKEN"} & set(seen[0])) and "PATH" in seen[0]


# ---------------------------------------------------------------- FIX7-4: added never moves


def test_parse_refuses_an_added_in_the_future():
    from harnesslib import policy as P
    doc = yaml.safe_load(BASE_REG.replace("rules:\n", "rules:\n" + entry("PR-05", "harness-abp-x").replace(
        f"added: {TODAY}", f"added: {TODAY + timedelta(days=30)}").replace(f"{D56}", f"{TODAY + timedelta(days=86)}"), 1))
    with pytest.raises(P.PolicyError, match="in the future"):
        AA.parse(doc, today=TODAY)
    AA.parse(doc)                       # without today (a person's tool) it still reads


def test_moving_added_forward_is_a_configuration_error(tmp_path, config_dir):
    shipped = (HARNESS / "config" / AA.FILE_NAME).read_text()
    e = AA.parse(yaml.safe_load(shipped)).entries[0]          # the first entry (beta.6 added a second scans entry)
    new_added = max(e.added, TODAY) + timedelta(days=1)       # forward, as far as parse allows (tomorrow)
    moved = shipped.replace(f"added: {e.added}", f"added: {new_added}").replace(
        f"backlog_blocks_from: {e.backlog_blocks_from}", f"backlog_blocks_from: {new_added + timedelta(days=56)}")
    assert moved != shipped and not AA.parse(yaml.safe_load(moved)).entries[0].stretched   # the bypass: not stretched
    assert AA.added_moved(shipped, moved) and AA.added_moved(shipped, shipped) == []
    # a later date with the same added is the way to postpone: stretched, needs an owner, listed nightly
    later = shipped.replace(f"backlog_blocks_from: {e.backlog_blocks_from}", f"backlog_blocks_from: {e.backlog_blocks_from + timedelta(days=30)}")
    assert AA.added_moved(shipped, later) == []
    central = tmp_path / "central"
    shutil.copytree(HARNESS / "config", central)
    (central / AA.FILE_NAME).write_text(moved)
    results = tmp_path / "r"
    results.mkdir()
    v = A.aggregate(results, config_dir, "pr-gate", "pull_request", {}, central_dir=central, base_agent_added=shipped)
    assert v.overall == "CONFIG_ERROR" and any("never changes" in x for x in v.errors), v.errors


def test_the_gate_reads_the_base_registry_and_passes_it_to_the_verdict(tmp_path, monkeypatch):
    """FIX7-4 wiring: cmd_aggregate reads agent-added.yml at the base commit (harness repo only)."""
    import argparse
    from harnesslib import __main__ as M
    from harnesslib import paths
    repo = tmp_path / "repo"
    rel = "harness/config/" + AA.FILE_NAME
    write(repo, {rel: "version: 1\n# base\n"})
    git = ["git", "-c", "user.name=t", "-c", "user.email=t@t", "-C", str(repo)]
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    subprocess.run([*git, "add", "-A"], check=True)
    subprocess.run([*git, "commit", "-qm", "base"], check=True)
    sha = subprocess.run([*git, "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
    write(repo, {rel: "version: 1\n# head\n"})
    monkeypatch.setattr(M, "REPO", repo)
    monkeypatch.setattr(M, "CENTRAL", repo / "harness" / "config")
    monkeypatch.setattr(M, "_BASE_OK", set())
    monkeypatch.setattr(paths, "is_central", lambda: True)
    assert M._base_agent_added(sha) == "version: 1\n# base\n"
    monkeypatch.setattr(paths, "is_central", lambda: False)
    assert M._base_agent_added(sha) is None
    monkeypatch.setattr(paths, "is_central", lambda: True)
    assert M._base_agent_added("") is None                       # a push: nothing to compare
    seen = {}

    class Stop(Exception):
        pass

    def fake(*a, **k):
        seen.update(k)
        raise Stop
    monkeypatch.setattr(M.A, "aggregate", fake)
    monkeypatch.setattr(M, "_base_switched_off", lambda ref: (None, ""))
    monkeypatch.setattr(M, "_policy_now", lambda ref: (datetime.now(timezone.utc), ""))
    with pytest.raises(Stop):
        M.cmd_aggregate(argparse.Namespace(digest=None, base_ref=sha, results=str(tmp_path), workflow="pr-gate",
                                           event="pull_request", findings="", draft=False, light=False))
    assert seen["base_agent_added"] == "version: 1\n# base\n"


def test_est07_holds_only_languages_no_other_workflow_scans(tmp_path):
    """SEC7-2 at run time: whatever a later change did to the workflows, an entry's language that another
    workflow scans is not held; the honest case stays held; unreadable workflows hold nothing."""
    aa = AA.parse(yaml.safe_load(scan_entry("lang-n", "lang-q")))
    write(tmp_path, {WF: wf(job("more", "lang-n", "${{ matrix.language }}"), job("q", "lang-q", "${{ matrix.language }}")),
                     OTHER: wf(job("own", "lang-p", "${{ matrix.language }}"))})
    held = AA.unshared_scans(aa, tmp_path)
    assert held.scan_until(f"{WF}:more", f"{WF}:more/language:lang-n", TODAY) == D56
    write(tmp_path, {OTHER: wf(job("own", "lang-n", "${{ matrix.language }}"))})
    held = AA.unshared_scans(aa, tmp_path)
    assert held.scan_until(f"{WF}:more", f"{WF}:more/language:lang-n", TODAY) is None
    assert held.scan_until(f"{WF}:q", f"{WF}:q/language:lang-q", TODAY) == D56
    assert AA.unshared_scans(aa, tmp_path / "missing").of("scans") == []
