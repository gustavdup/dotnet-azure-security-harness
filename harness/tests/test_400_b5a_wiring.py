"""4.0.0-beta.5 PR A: the wiring. Workflow shape (addon-integrity.yml, addon-integrity-lock.yml, the
gate's two jobs and the add-on's caller part), S2 (no head code runs), SM6 (the image pin line), the config, the
light runner (binds, NOT_BUILT, base predates integrity), INT-LOCKS, INT-WORKFLOW and the result file."""
from __future__ import annotations

import os
import re
import shlex
import subprocess
from pathlib import Path

import pytest
import yaml

from test_400_b5a_fakes import AGENT, FakeGh, commit, commits_route, event, merge_repo, rules_route
from harnesslib.integrity import config, light, locks, result, workflow
from harnesslib.integrity.result import Row

ROOT = Path(__file__).resolve().parents[2]
WF = ROOT / ".github" / "workflows"
GATE = WF / "gate.yml"
TEMPLATE = ROOT / "harness" / "templates" / "caller" / "pr-gate.yml"
PART = ROOT / "harness" / "templates" / "caller" / "parts" / "addon-integrity.yml"
INTEGRITY = WF / "addon-integrity.yml"
LOCK = WF / "addon-integrity-lock.yml"


def load(p: Path) -> dict:
    return yaml.safe_load(p.read_text())


def on(doc):
    return doc.get("on", doc.get(True))


@pytest.fixture(autouse=True)
def _agents(monkeypatch):
    monkeypatch.setenv("HARNESS_AGENT_LOGINS", AGENT)


# ------------------------------------------------------------------ the gate's two jobs


def render(expr: str, draft: bool, base: str, default: str = "main", event: str = "pull_request",
           pr_draft: bool | None = False) -> str:
    """The name expression evaluated (&&, ||, != and string literals, as GitHub does). draft: the gate's
    own answer is a draft one (draft-pass or draft-fail). pr_draft: the payload's pull_request.draft
    (None on push)."""
    inner = expr.strip()
    assert inner.startswith("${{") and inner.endswith("}}")
    py = inner[3:-2].replace("&&", " and ").replace("||", " or ")
    py = py.replace("startsWith(needs.harness.outputs.verdict, 'draft-')", repr(draft))
    py = py.replace("github.event.pull_request.draft", repr(pr_draft))
    py = py.replace("github.event_name", repr(event))
    py = py.replace("github.event.pull_request.base.ref", repr(base))
    py = py.replace("github.event.repository.default_branch", repr(default))
    return eval(py, {"__builtins__": {}})  # noqa: S307 - our own workflow text, three literals substituted


@pytest.mark.parametrize("path", [GATE, PART])
def test_name_expression_gives_three_names(path):
    job = load(path)["jobs"]["integrity-verdict"]
    assert job["name"] == workflow.INTEGRITY_VERDICT_NAME
    assert render(job["name"], True, "main") == "Draft integrity verdict (base checked)"
    assert render(job["name"], True, "feature/v4") == "Draft integrity verdict (base checked)"
    assert render(job["name"], False, "feature/v4") == "Branch integrity verdict (base checked)"
    assert render(job["name"], False, "main") == "Integrity verdict (base checked)"
    # S8 (review of #330): on push the skipped job carries a name no ruleset requires
    assert render(job["name"], False, "", event="push", pr_draft=None) == "Integrity checks (pull requests only)"


@pytest.mark.parametrize("path", [GATE, PART])
@pytest.mark.parametrize("base", ["main", "feature/v4"])
def test_m2_a_draft_pull_request_never_reports_a_required_name(path, base):
    # Review of #333, M2: an agent's draft gets the full gate (verdict pass, not draft-pass) but light
    # integrity checks. It must report the draft name, whatever the gate's answer.
    job = load(path)["jobs"]["integrity-verdict"]
    for gate_draft in (False, True):
        assert render(job["name"], gate_draft, base, pr_draft=True) == "Draft integrity verdict (base checked)"


@pytest.mark.parametrize("path", [GATE, PART])
def test_integrity_verdict_never_skippable_on_pull_requests(path):
    jobs = load(path)["jobs"]
    v = jobs["integrity-verdict"]
    assert v["if"].replace(" ", "") == "${{always()&&github.event_name=='pull_request'}}"
    assert v["needs"] == ["harness", "verdict", "integrity"] and "continue-on-error" not in v
    i = jobs["integrity"]
    assert i["needs"] == ["verdict"] and "needs.verdict.result == 'success'" in i["if"]


def run_verdict_step(tmp_path, gate: str, res: str, mode: str = "full", verdict: str = "pass", pr_draft: str = "false",
                     path: Path = GATE) -> subprocess.CompletedProcess:
    script = next(x for x in load(path)["jobs"]["integrity-verdict"]["steps"] if x["name"] == "Integrity verdict")["run"]
    env = {"PATH": os.environ["PATH"], "GATE": gate, "RESULT": res, "TABLE": "| t |", "MODE": mode,
           "VERDICT": verdict, "PR_DRAFT": pr_draft, "GITHUB_STEP_SUMMARY": str(tmp_path / "summary.md")}
    return subprocess.run(["bash", "-e", "-c", script], env=env, capture_output=True, text=True)


@pytest.mark.parametrize("gate", ["failure", "cancelled", "skipped", ""])
def test_integrity_verdict_fails_when_gate_did_not_pass(tmp_path, gate):
    p = run_verdict_step(tmp_path, gate, "pass")
    assert p.returncode == 1 and "not run: fix the gate first" in p.stdout


@pytest.mark.parametrize("res,code", [("pass", 0), ("fail", 1), ("", 1)])
def test_integrity_verdict_reads_result(tmp_path, res, code):
    assert run_verdict_step(tmp_path, "success", res).returncode == code


def test_gate_and_template_bodies_equal_except_uses():
    g, t = load(GATE)["jobs"], load(PART)["jobs"]
    gv = dict(g["integrity-verdict"])
    first, *rest = gv.pop("steps")
    assert first["name"] == "Base branch (exact names only)"      # the harness repo only (M6)
    assert {**gv, "steps": rest} == t["integrity-verdict"]
    gi, ti = dict(g["integrity"]), dict(t["integrity"])
    assert gi.pop("uses") == "./.github/workflows/addon-integrity.yml"
    assert re.fullmatch(r"OWNER/HARNESS/\.github/workflows/addon-integrity\.yml@CHANGE-ME-40-char-commit-sha", ti.pop("uses"))
    assert gi == ti
    assert "OWNER/HARNESS/.github/workflows/addon-integrity.yml@CHANGE-ME-40-char-commit-sha # vX.Y.Z" in PART.read_text()
    # The core template holds no add-on job, and no core job needs one (open-core rule 5).
    core = load(TEMPLATE)["jobs"]
    assert not set(core) & set(t)
    for name, job in list(core.items()) + [(n, j) for n, j in g.items() if n not in t]:
        needs = job.get("needs") or []
        assert not set([needs] if isinstance(needs, str) else needs) & set(t), name


def test_gate_has_no_labeled_trigger():
    types = on(load(GATE))["pull_request"]["types"]
    assert "labeled" not in types and "unlabeled" not in types


def test_integrity_permissions_ceiling():
    perms = load(GATE)["jobs"]["integrity"]["permissions"]
    assert perms == {"contents": "read", "pull-requests": "read", "issues": "read", "actions": "read", "packages": "read"}
    doc = load(INTEGRITY)
    assert doc["permissions"] == {} and "secrets" not in on(doc)["workflow_call"]
    for name, job in doc["jobs"].items():
        assert set(job.get("permissions", {}).items()) <= set(perms.items()), name


# ------------------------------------------------------------------ S2: no head code runs

_INTERP = re.compile(r"(?:^|[\s;|&(])(?:python3?|bash|sh|node|\"\$INT_PY\"|\$INT_PY)(?:\s+-[A-Za-z]+)*\s+(\S+)")


def run_paths(doc) -> list:
    out = []
    for job in doc["jobs"].values():
        for step in job.get("steps", []):
            for line in str(step.get("run", "")).splitlines():
                for m in _INTERP.finditer(line):
                    out.append(m.group(1).strip("'\""))
            if str(step.get("uses", "")).startswith("./"):
                out.append(step["uses"])
    return out


@pytest.mark.parametrize("path", [INTEGRITY, LOCK])
def test_no_step_executes_head_code(path):
    paths = run_paths(load(path))
    assert paths, "the parser found no interpreter call: it is broken"
    for p in paths:
        assert not p.startswith(("repo/", "./repo", "$GITHUB_WORKSPACE/harness", "${GITHUB_WORKSPACE}/harness",
                                 "harness/", "./")), (path.name, p)


def test_s2_parser_catches_a_head_script():
    doc = {"jobs": {"a": {"steps": [{"run": "bash repo/harness/bin/x.sh"}, {"run": "python3 -P harness/x.py"},
                                    {"uses": "./.github/actions/x"}]}}}
    assert run_paths(doc) == ["repo/harness/bin/x.sh", "harness/x.py", "./.github/actions/x"]


def test_lock_workflow_shape():
    text = LOCK.read_text()
    doc = yaml.safe_load(text)
    assert set(on(doc)) == {"pull_request_target"}
    assert doc["permissions"] == {}
    job = doc["jobs"]["lock"]
    assert job["name"] == "Integrity files unchanged (base checked)"
    assert all(v == "read" for v in job["permissions"].values())
    assert not re.search(r"(checks|statuses|contents|issues|pull-requests)\s*:\s*write", text)
    for step in job["steps"]:
        assert "ref" not in (step.get("with") or {}) and "repository" not in (step.get("with") or {})
    assert "secrets." not in text
    assert job["concurrency"]["cancel-in-progress"] is False


def test_lock_never_in_template():
    assert not (ROOT / "harness" / "templates" / "caller" / "integrity-lock.yml").exists()


# ------------------------------------------------------------------ SM6: the image pin line


def test_integrity_carries_the_image_marker():
    lines = [x for x in INTEGRITY.read_text().splitlines() if "# harness-image" in x]
    assert lines == ["  HARNESS_IMAGE: '' # harness-image"]


def test_every_workflow_that_pulls_the_image_has_the_marker():
    for p in sorted(WF.glob("*.yml")):
        text = p.read_text()
        if re.search(r'docker (pull|create)[^\n]*"\$HARNESS_IMAGE"', text):
            assert re.search(r"(?m)^  HARNESS_IMAGE: .* # harness-image$", text), p.name


# ------------------------------------------------------------------ the result job (shell, from outputs only)


def run_result(tmp_path, **env) -> str:
    script = load(INTEGRITY)["jobs"]["result"]["steps"][0]["run"]
    out = tmp_path / "out"
    out.write_text("")
    e = {"PATH": os.environ["PATH"], "GITHUB_OUTPUT": str(out), "LIGHT_TABLE": "", "SENTINEL_TABLE": ""}
    e.update(env)
    subprocess.run(["bash", "-e", "-c", script], env=e, check=True, capture_output=True)
    return re.search(r"^result=(\w+)$", out.read_text(), re.M).group(1)


@pytest.mark.parametrize("env,want", [
    (dict(LIGHT="pass", LIGHT_JOB="success", CENTRAL="0", MODE="full", SENTINEL_JOB="skipped"), "pass"),
    (dict(LIGHT="pass", LIGHT_JOB="success", CENTRAL="1", MODE="light", SENTINEL_JOB="skipped"), "pass"),
    (dict(LIGHT="pass", LIGHT_JOB="success", CENTRAL="1", MODE="full", SENTINEL="pass", SENTINEL_JOB="success"), "pass"),
    (dict(LIGHT="pass", LIGHT_JOB="success", CENTRAL="1", MODE="full", SENTINEL_JOB="skipped"), "fail"),
    (dict(LIGHT="pass", LIGHT_JOB="success", CENTRAL="1", MODE="full", SENTINEL="fail", SENTINEL_JOB="failure"), "fail"),
    (dict(LIGHT="fail", LIGHT_JOB="failure", CENTRAL="0", MODE="full", SENTINEL_JOB="skipped"), "fail"),
    (dict(LIGHT="", LIGHT_JOB="cancelled", CENTRAL="", MODE="", SENTINEL_JOB="skipped"), "fail"),
])
def test_result_job(tmp_path, env, want):
    assert run_result(tmp_path, **env) == want


# ------------------------------------------------------------------ config


def cfg_text(**over):
    base = Path(config.default_path()).read_text()
    for old, new in over.items():
        base = base.replace(old, new)
    return base


@pytest.mark.parametrize("old,new,msg", [
    ("INT-LOCKS:     {runs_in: all,     mode: light,", "INT-LOCKS:     {mode: light,", "no runs_in"),
    ("INT-LOCKS:     {runs_in: all,     mode: light,", "INT-LOCKS:     {runs_in: all,", "no mode"),
    ("binds: agent}", "binds: agent, extra: 1}", "unknown key"),
    ("budget_s:", "surprise: 1\nbudget_s:", "unknown key"),
    ("module: locks,", "module: ../guards,", "plain module name"),
    ("module: locks,", "module: harnesslib.guards,", "plain module name"),
])
def test_config_refusals(old, new, msg):
    with pytest.raises(config.ConfigError, match=msg):
        config.parse(cfg_text(**{old: new}))


def test_config_declares_all_checks():
    c = config.load()
    assert [x.id for x in c.checks] == ["INT-UNICODE", "INT-PHRASES", "INT-LOCKS", "INT-WORKFLOW", "INT-SETTINGS",
                                        "INT-BASETESTS", "INT-SENTINEL"]
    assert c.label_change == "harness-integrity-change" and c.label_loosen == "harness-integrity-loosen"


# ------------------------------------------------------------------ the light runner


def ctx(tmp_path, cls="person", changed=(), central=True, **kw):
    from harnesslib.integrity import Context
    (tmp_path / "b").mkdir(exist_ok=True)
    (tmp_path / "h").mkdir(exist_ok=True)
    return Context(repo=tmp_path, base_tree=tmp_path / "b", head_tree=tmp_path / "h", changed=list(changed),
                   event=event(), cls=cls, central=central, config=config.load(), **kw)


def test_missing_module_is_not_built_and_fails(tmp_path):
    rows = light.run_check(config.Check("INT-X", "all", "light", "no_such_module_b5a", "everyone"), ctx(tmp_path))
    assert rows[0].status == "NOT_BUILT" and result.outcome(rows) == "fail"


def test_crash_is_error(tmp_path, monkeypatch):
    monkeypatch.setattr(locks, "run", lambda c: 1 / 0)
    rows = light.run_check(config.Check("INT-LOCKS", "all", "light", "locks", "everyone"), ctx(tmp_path))
    assert rows[0].status == "ERROR"


@pytest.mark.parametrize("binds", ["everyone", "agent", "agent_block_person_warn", "agent_block_person_notice"])
@pytest.mark.parametrize("cls", ["person", "dependabot", "agent"])
@pytest.mark.parametrize("status", ["FAIL", "WARN", "PASS", "NOT_BUILT", "ERROR"])
def test_binds_never_lower_a_status(binds, cls, status):
    order = {"PASS": 0, "WARN": 1, "FAIL": 2, "NOT_BUILT": 2, "ERROR": 2}
    got = light._bind(config.Check("INT-X", "all", "light", "x", binds), [Row("INT-X", status, "d")], cls)[0].status
    assert order[got] >= order[status]
    if status == "FAIL":
        assert got == "FAIL"
    want_promote = cls == "agent" and binds != "everyone" and status == "WARN"
    assert (got == "FAIL") == (status in ("FAIL",) or want_promote) or status in ("NOT_BUILT", "ERROR")


def test_checks_for_job():
    c = config.load()
    ids = lambda mode, central: [x.id for x in light.checks_for_job(c, mode, central)]  # noqa: E731
    assert ids("light", True) == ["INT-UNICODE", "INT-PHRASES", "INT-LOCKS", "INT-WORKFLOW"]
    assert ids("full", True) == ids("full", False) == ["INT-UNICODE", "INT-PHRASES", "INT-LOCKS", "INT-WORKFLOW",
                                                       "INT-SETTINGS", "INT-BASETESTS"]
    assert light.mode_of(event(draft=True)) == "light" and light.mode_of(event()) == "full"


def light_gh():
    gh = FakeGh()
    commits_route(gh, [commit()])
    return gh


def test_base_predates_integrity_fails(tmp_path):
    repo = merge_repo(tmp_path / "r", {"README.md": "x\n"},
                      {"harness/lib/harnesslib/integrity/__init__.py": "x = 1\n"})
    res = light.build(repo, event(), central=True, settings_dir=".harness", cfg=config.load(), gh=light_gh(),
                      work=tmp_path / "w")
    assert [r.id for r in res.rows] == [light.BOOTSTRAP_ID] and res.result == "fail"
    assert "judged by people" in res.rows[0].detail


def test_light_build_on_a_merge_commit(tmp_path):
    base = {"harness/lib/harnesslib/integrity/__init__.py": "x = 1\n", "README.md": "x\n"}
    repo = merge_repo(tmp_path / "r", base, {"README.md": "y\n"})
    res = light.build(repo, event(), central=True, settings_dir=".harness", cfg=config.load(), gh=light_gh(),
                      work=tmp_path / "w")
    by = {r.id: r.status for r in res.rows}
    assert by["INT-LOCKS"] == "PASS" and by["INT-WORKFLOW"] == "PASS"
    assert res.cls == "person" and res.mode == "full"
    assert (tmp_path / "w" / "head" / "README.md").read_text() == "y\n"


def test_light_main_writes_outputs(tmp_path, monkeypatch):
    import json
    repo = merge_repo(tmp_path / "r", {"harness/lib/harnesslib/integrity/__init__.py": "x\n"}, {"a.txt": "a\n"})
    (tmp_path / "e.json").write_text(json.dumps(event()))
    out = tmp_path / "gho"
    monkeypatch.setattr("harnesslib.selfimprove.gh.client", lambda **kw: light_gh())
    rc = light.main(["--repo", str(repo), "--event", str(tmp_path / "e.json"), "--central", "1",
                     "--out", str(tmp_path / "r.json"), "--github-output", str(out)])
    text = out.read_text()
    assert re.search(r"^result=(pass|fail)$", text, re.M) and "table<<EOF_" in text and "mode=full" in text
    assert result.read(tmp_path / "r.json").result in ("pass", "fail") and rc in (0, 1)


# ------------------------------------------------------------------ INT-LOCKS and INT-WORKFLOW


def test_int_locks_agent_touching_integrity_config_fails(tmp_path):
    rows = locks.run(ctx(tmp_path, cls="agent", changed=["harness/config/integrity.yml", "README.md"]))
    assert [r.status for r in rows] == ["FAIL"] and rows[0].items == ["harness/config/integrity.yml"]


def test_int_locks_person_passes(tmp_path):
    rows = light.run_check(config.load().check("INT-LOCKS"),
                           ctx(tmp_path, cls="person", changed=["harness/config/integrity.yml"]))
    assert result.outcome(rows) == "pass"


def caller(settings=".harness", integrity_sha="1" * 40, gate_sha="1" * 40, drop=False, edit=False):
    from harnesslib import wfregistry
    t = wfregistry.compose("pr-gate.yml", TEMPLATE.read_text(), ROOT / "harness").replace("OWNER/HARNESS", "acme/harness")
    t = t.replace("pr-gate.yml@CHANGE-ME-40-char-commit-sha", f"pr-gate.yml@{gate_sha}")
    t = t.replace("addon-integrity.yml@CHANGE-ME-40-char-commit-sha", f"addon-integrity.yml@{integrity_sha}")
    t = t.replace("      settings-dir: .harness\n\n  integrity-verdict", f"      settings-dir: {settings}\n\n  integrity-verdict")
    if drop:
        doc = yaml.safe_load(t)
        del doc["jobs"]["integrity"]
        t = yaml.safe_dump(doc)
    if edit:
        e = t.replace('fix the gate first"; exit 1; fi', 'fix the gate first"; exit 0; fi', 1)
        assert e != t
        t = e
    return t


def ids(text):
    return [i for i, _ in workflow.caller_integrity_problems(text)]


def test_caller_integrity_rules():
    assert ids(caller()) == []
    assert ids(caller(drop=True)) == ["companion_not_called"]
    assert ids(caller(integrity_sha="2" * 40)) == ["companion_pin_differs"]
    assert ids(caller(edit=True)) == ["companion_shape"]


def write_tree(root: Path, files: dict):
    for p, t in files.items():
        (root / p).parent.mkdir(parents=True, exist_ok=True)
        (root / p).write_text(t)


def test_int_workflow_product_settings_dir_differs_fails(tmp_path):
    c = ctx(tmp_path, central=False)
    write_tree(c.base_tree, {".github/workflows/pr-gate.yml": caller()})
    write_tree(c.head_tree, {".github/workflows/pr-gate.yml": caller(settings=".other")})
    rows = workflow.run(c)
    assert rows[0].status == "FAIL" and any("settings-dir" in i for i in rows[0].items)


def test_int_workflow_first_run_is_a_pass_with_notice(tmp_path):
    c = ctx(tmp_path, central=False)
    write_tree(c.head_tree, {".github/workflows/pr-gate.yml": caller()})
    rows = workflow.run(c)
    assert rows[0].status == "PASS" and "first integrity run" in rows[0].detail


def test_int_workflow_second_verdict_job_fails(tmp_path):
    c = ctx(tmp_path, central=True)
    x = "on: push\njobs:\n  v:\n    name: Branch integrity verdict\n    runs-on: x\n    steps: [{run: 'true'}]\n"
    write_tree(c.head_tree, {".github/workflows/x.yml": x})
    assert workflow.run(c)[0].status == "FAIL"


def test_this_repo_workflows_are_clean():
    files = workflow.head_workflows(ROOT)
    assert workflow.unacceptable(files, central=True) == []


@pytest.mark.parametrize("name,hit", [("Build ${{ matrix.os }}", False), ("Integrity verdict (copy)", True),
                                      ("x ${{ 'Integrity verdict' }}", True), ("pin not older than the base", True),
                                      ("Final verdicts", True), ("Results and fix-it summary", False)])
def test_reserved_in(name, hit):
    assert bool(workflow.reserved_in(name)) is hit


# ------------------------------------------------------------------ result file


def test_result_rules_and_table():
    assert result.outcome([]) == "fail"
    assert result.outcome([Row("A", "PASS"), Row("B", "WARN")]) == "pass"
    for bad in ("FAIL", "NOT_BUILT", "ERROR"):
        assert result.outcome([Row("A", "PASS"), Row("B", bad)]) == "fail"
    with pytest.raises(ValueError):
        Row("A", "SKIPPED")
    big = result.Result("full", "person", [Row("A", "FAIL", "x" * 100, [f"p{i}" for i in range(5000)])] * 30)
    t = result.table(big)
    assert len(t.encode()) <= result.TABLE_CAP and "@" not in result.table(result.Result("full", "person", [Row("A", "PASS", "@x")]))[:0]


# ---------------------------------------------------------------- guards after #324 (WF-01)


def _wf_files():
    from harnesslib import guards
    return guards.read_tree(ROOT, ".github/workflows/*.yml")


def _wf01(files, source=""):
    from harnesslib import guards
    out = guards.workflow_hardening(files, harness_source=source)
    return [str(f) for f in (getattr(out, "findings", None) or [])], out


def test_wf01_accepts_this_repo_with_the_integrity_lock_and_verdicts():
    findings, out = _wf01(_wf_files())
    assert out.status == "PASS", findings


@pytest.mark.parametrize("edit,why", [
    (lambda t: t.replace("  pull_request_target:\n", "  pull_request_target:\n  push:\n", 1), "more than pull_request_target"),
    (lambda t: t.replace("contents: read", "contents: write", 1), "more than read"),
    (lambda t: t.replace("          path: base ", "          ref: ${{ github.event.pull_request.head.sha }}\n          path: base ", 1),
     "pull request code"),
])
def test_wf01_refuses_the_integrity_lock_in_another_shape(edit, why):
    from harnesslib import guards
    files = _wf_files()
    p = ".github/workflows/addon-integrity-lock.yml"
    new = edit(files[p])
    assert new != files[p]
    files[p] = new
    findings, out = _wf01(files)
    assert out.status != "PASS" and any("pull_request_target" in f for f in findings), findings
    assert guards.registered_prt_shape(guards.yaml.safe_load(new)), why


def test_wf01_the_integrity_lock_shape_is_accepted_in_its_own_file_only():
    files = _wf_files()
    files[".github/workflows/other-lock.yml"] = files[".github/workflows/addon-integrity-lock.yml"]
    findings, out = _wf01(files)
    assert out.status != "PASS" and any("other-lock.yml" in f and "pull_request_target" in f for f in findings), findings


def test_wf01_a_reserved_name_outside_the_canonical_jobs_fails():
    files = _wf_files()
    files[".github/workflows/x.yml"] = ("name: x\non: pull_request\npermissions: {}\njobs:\n  a:\n    name: Integrity verdict\n"
                                        "    runs-on: ubuntu-24.04\n    timeout-minutes: 5\n    steps:\n      - run: true\n")
    findings, out = _wf01(files)
    assert out.status != "PASS" and any("reserved check name" in f for f in findings), findings


def test_wf01_product_caller_with_the_template_integrity_jobs_passes_and_an_edited_one_fails():
    from harnesslib import guards
    from harnesslib import wfregistry
    tpl = wfregistry.compose("pr-gate.yml", TEMPLATE.read_text(), ROOT / "harness")
    sha = "1" * 40
    good = tpl.replace("OWNER/HARNESS", "acme/harness").replace("CHANGE-ME-40-char-commit-sha # vX.Y.Z", f"{sha} # v4.0.0-beta.5")
    files = {".github/workflows/pr-gate.yml": good}
    assert guards.companion_caller_problems(files) == []
    assert not [p for p in guards.reserved_name_problems(files, central=False)]
    files[".github/workflows/pr-gate.yml"] = good.replace('[ "$RESULT" = "pass" ]', '[ "$RESULT" = "pass" ] || true;')
    assert [p.rule for p in guards.companion_caller_problems(files)] == ["wf-companion-caller"]


# ---------------------------------------------------------------- PR-06 (PR325b-S4, review A4)


def test_pr06_the_class_from_the_earlier_step_decides(monkeypatch):
    from harnesslib import __main__ as M
    for k, v in {"HARNESS_PR_AUTHOR": "alice", "HARNESS_PR_AUTHOR_TYPE": "User", "HARNESS_PR_HEAD_REF": "fix/deps",
                 "HARNESS_AGENT_LOGINS": ""}.items():
        monkeypatch.setenv(k, v)
    monkeypatch.setattr(M, "_base", lambda: "b" * 40)
    monkeypatch.delenv("HARNESS_PR_CLASS", raising=False)
    assert M._agent_pr() is False                           # no class passed: the env rule alone
    for cls, want in (("agent", True), ("person", False), ("dependabot", False), ("", True), ("odd", True)):
        monkeypatch.setenv("HARNESS_PR_CLASS", cls)
        assert M._agent_pr() is want, cls


def test_pr06_review_a4_is_an_agent_pr_through_the_real_rule(monkeypatch, tmp_path, capsys):
    """Review A4: a person opens a pull request of an agent's commits from a plain branch. The class
    step (`pr-class`, the real classify on a fake read-only API) says agent."""
    import json as _json

    from harnesslib import __main__ as M
    from harnesslib.selfimprove import gh as ghmod
    ev = tmp_path / "event.json"
    ev.write_text(_json.dumps(event(author="alice", head_ref="fix/deps")))
    gh = FakeGh()
    commits_route(gh, [commit(sha="1" * 40, author="alice"), commit(sha="2" * 40, author=AGENT, committer=AGENT)])
    gh.routes["/repos/acme/harness/compare/main..." + "2" * 40] = {"status": "ahead"}
    rules_route(gh, "fix/deps", protected=False)
    monkeypatch.setenv("HARNESS_AGENT_LOGINS", AGENT)
    monkeypatch.setenv("GITHUB_EVENT_PATH", str(ev))
    monkeypatch.setenv("GH_TOKEN", "x")
    monkeypatch.setattr(ghmod, "client", lambda **k: gh)
    assert M._pr_class() == "agent"
    assert any(p.endswith("/pulls/7/commits") for p, _ in gh.calls)
    commits_route(gh, [commit(sha="1" * 40, author="alice")])
    assert M._pr_class() == "person"
    commits_route(gh, ghmod.GitHubError(403, "forbidden", "x"))
    assert M._pr_class() == "agent"                          # a failed read: fail closed
    monkeypatch.delenv("GH_TOKEN")
    assert M._pr_class() == "agent"
    ev.write_text("{}")
    assert M._pr_class() == ""                               # not a pull request


def test_pr06_only_the_class_step_before_the_restore_holds_the_token():
    """Review of #330 (low): no step that runs after the app's code holds the token."""
    wf = yaml.safe_load((WF / "pr-gate.yml").read_text())
    job = wf["jobs"]["build-test"]
    assert job["permissions"] == {"packages": "read", "contents": "read", "pull-requests": "read"}
    steps = job["steps"]
    restore = next(i for i, s in enumerate(steps) if s.get("id") == "restore")
    cls = next(i for i, s in enumerate(steps) if s.get("id") == "prclass")
    assert cls < restore and steps[cls]["env"]["GH_TOKEN"] == "${{ github.token }}"
    assert "python -m harnesslib pr-class" in steps[cls]["run"]
    assert wf["env"]["PYTHONSAFEPATH"] == "1"       # never a pull request's root harnesslib/ or yaml.py
    assert [s.get("name") for s in steps[restore:] if "GH_TOKEN" in (s.get("env") or {})] == []
    seal = next(s for s in steps if s.get("id") == "seal-tests")
    assert seal["env"]["HARNESS_PR_CLASS"] == "${{ steps.prclass.outputs.class }}"



# ---------------------------------------------------------------- open core: the core without the add-on


def test_core_rules_without_add_on_fragments(tmp_path, monkeypatch):
    """With no add-on fragment, the core checks no companion and knows only its own reserved names; a
    caller that still holds the add-on jobs is refused (they could report a check nobody registered)."""
    from harnesslib import guards, wfregistry
    home = tmp_path / "home"
    (home / "templates" / "caller").mkdir(parents=True)
    monkeypatch.setenv("HARNESS_HOME", str(home))
    assert wfregistry.load_companions() == () and wfregistry.load_rules().prt_workflows == ()
    assert wfregistry.compose("pr-gate.yml", "jobs: {}\n") == "jobs: {}\n"
    core = TEMPLATE.read_text().replace("OWNER/HARNESS", "acme/harness").replace(
        "CHANGE-ME-40-char-commit-sha # vX.Y.Z", "1" * 40 + " # v4.0.0-beta.5")
    assert guards.companion_caller_problems({".github/workflows/pr-gate.yml": core}) == []
    assert guards.reserved_name_problems({".github/workflows/pr-gate.yml": core}, central=False) == []
    files = _wf_files()
    findings, out = _wf01(files)
    assert out.status != "PASS" and any("addon-integrity-lock.yml" in f and "pull_request_target" in f for f in findings)


@pytest.mark.parametrize("frag,why", [
    ("version: 1\nreserved_names: [Final verdict]\n", "already registered"),
    ("version: 1\nprt_workflows: [x.yml]\nloosen: true\n", "unknown key"),
    ("version: 2\n", "version"),
])
def test_a_rule_fragment_cannot_repeat_or_loosen(tmp_path, monkeypatch, frag, why):
    from harnesslib import guards, wfregistry
    home = tmp_path / "home"
    (home / "config" / "workflow-rules.d").mkdir(parents=True)
    (home / "config" / "workflow-rules.d" / "x.yml").write_text(frag)
    monkeypatch.setenv("HARNESS_HOME", str(home))
    with pytest.raises(wfregistry.RegistryError, match=why):
        wfregistry.load_rules()
    assert [p.rule for p in guards.reserved_name_problems({}, central=True)] == ["wf-registry"]


def test_core_modules_never_import_the_add_on():
    lib = ROOT / "harness" / "lib" / "harnesslib"
    for p in lib.glob("*.py"):
        text = p.read_text()
        assert not re.search(r"from \.integrity\b|import harnesslib\.integrity|from harnesslib\.integrity", text), p.name


def test_install_callers_adds_the_part_only_with_the_add_on(tmp_path):
    from harnesslib import install, wfregistry
    text = TEMPLATE.read_text()
    composed = wfregistry.compose("pr-gate.yml", text, ROOT / "harness")
    assert "\n  integrity-verdict:\n" in composed and "\n  integrity-verdict:\n" not in text
    home = tmp_path / "core"
    (home / "templates" / "caller").mkdir(parents=True)
    assert wfregistry.compose("pr-gate.yml", text, home) == text
    added = install._add_parts("pr-gate.yml", text.replace("OWNER/HARNESS", "acme/h").replace(
        "CHANGE-ME-40-char-commit-sha # vX.Y.Z", "1" * 40 + " # v4.0.0"), ROOT / "harness", "acme/h", "1" * 40, "4.0.0",
        {"pr-gate.yml"})
    assert "acme/h/.github/workflows/addon-integrity.yml@" + "1" * 40 + " # v4.0.0" in added


# ---------------------------------------------------------------- M5: every base file the integrity jobs run is locked


def _module_file(lib: Path, dotted: str):
    p = lib.joinpath(*dotted.split("."))
    if (p / "__init__.py").is_file():
        return p / "__init__.py"
    if p.with_suffix(".py").is_file():
        return p.with_suffix(".py")
    return None


def workflow_modules(lib: Path) -> list:
    """The module files every `-m harnesslib...` in the integrity workflows runs (round 13 I1: the
    sentinel job ran the core CLI, harnesslib/__main__.py, with GH_TOKEN set)."""
    found = []
    for wf in sorted((lib.parents[1] / ".github" / "workflows").glob("addon-integrity*.yml")):
        for mod in re.findall(r"-m\s+(harnesslib(?:\.[A-Za-z_][A-Za-z0-9_]*)*)", wf.read_text(encoding="utf-8")):
            p = lib.joinpath(*mod.split("."))
            for f in (p / "__main__.py", p / "__init__.py", p.with_suffix(".py")):
                if f.is_file():
                    found.append(f)
    return sorted(set(found))


def integrity_closure(lib: Path) -> list:
    """Every harnesslib file the lock, the light job and the sentinel can import from the base branch (an
    AST scan of every import, function-level ones included), starting from harnesslib/integrity/*.py (the
    light job loads its check modules from there by name) and from every module the integrity workflows
    run with -m."""
    import ast
    seen, todo = set(), sorted((lib / "harnesslib" / "integrity").glob("*.py")) + workflow_modules(lib)
    while todo:
        f = todo.pop()
        if f in seen:
            continue
        seen.add(f)
        mod = ".".join(f.relative_to(lib).with_suffix("").parts)
        pkg = mod if f.name == "__init__.py" else mod.rpartition(".")[0]
        if pkg.endswith(".__init__"):
            pkg = pkg[: -len(".__init__")]
        names = []
        for node in ast.walk(ast.parse(f.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Import):
                names += [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom):
                if node.level:
                    base = pkg.split(".")[: len(pkg.split(".")) - (node.level - 1)]
                    target = ".".join(base + ([node.module] if node.module else []))
                else:
                    target = node.module or ""
                names.append(target)
                names += [f"{target}.{a.name}" for a in node.names]
        for n in names:
            if not n.startswith("harnesslib"):
                continue
            parts = n.split(".")
            for i in range(1, len(parts) + 1):        # every package on the way is imported too
                m = _module_file(lib, ".".join(parts[:i]))
                if m is not None and m not in seen:
                    todo.append(m)
    return sorted(str(f.relative_to(lib.parents[1])) for f in seen)


def test_m5_every_base_file_the_integrity_jobs_run_is_a_lock_path_and_agent_locked():
    from harnesslib import agentpaths
    cfg = config.load(ROOT / "harness" / "config" / "integrity.yml")
    files = integrity_closure(ROOT / "harness" / "lib")
    assert "harness/lib/harnesslib/ghread.py" in files and "harness/lib/harnesslib/__init__.py" in files
    # The core CLI and what only it imports stay out: no integrity job runs them (round 13 I1).
    for gone in ("__main__.py", "botpr.py", "guards.py", "policy.py", "scanners.py", "versions.py"):
        assert f"harness/lib/harnesslib/{gone}" not in files, gone
    assert "harness/lib/harnesslib/integrity/__main__.py" in files
    unlocked = [f for f in files if not config.matches(f, cfg.lock_paths)]
    agent_free = [f for f in files if not agentpaths.locked_by(f, harness_repo=True)]
    assert (unlocked, agent_free) == ([], [])


def test_workflow_modules_are_found():
    mods = [str(f.relative_to(ROOT)) for f in workflow_modules(ROOT / "harness" / "lib")]
    assert "harness/lib/harnesslib/integrity/__main__.py" in mods
    assert not any(m in mods for m in ("harness/lib/harnesslib/__main__.py", "harness/lib/harnesslib/__init__.py"))


def test_the_egress_sandbox_files_and_images_are_agent_locked():
    """#332 (F): the egress allow-list, the agent's seccomp profile and the image folders are agent-locked."""
    from harnesslib import agentpaths
    for path in ("harness/config/egress.yml", "harness/config/agent-seccomp.json",
                 "harness/images/agent-base/Dockerfile", "harness/images/egress-proxy/Dockerfile",
                 "harness/images/egress-proxy/anything.py", "harness/lib/harnesslib/selfimprove/egress.py",
                 "harness/lib/harnesslib/selfimprove/egressproxy.py"):
        assert agentpaths.locked_by(path, harness_repo=True), path


# ---------------------------------------------------------------- M6 (review of #330): the base by exact name


def base_step(doc: dict, job: str) -> str:
    step = next(x for x in doc["jobs"][job]["steps"] if x.get("name") == "Base branch (exact names only)")
    assert step["shell"] == "bash" and set(step["env"]) == {"BASE", "DEFAULT", "BASES"}
    assert step["env"]["BASES"] == "${{ vars.HARNESS_INTEGRITY_BASES }}"
    return step["run"]


@pytest.mark.parametrize("base,bases,ok", [
    ("main", "", True),
    ("feature/v4", "feature/v4", True),
    ("feature/v4", " release/x , feature/v4 ", True),
    ("feature/zz-base", "feature/v4", False),
    ("feature/zz-base", "feature/*", False),
    ("feature/zz-base", "", False),
    ("feature/v4", "feature/v4x,feature/v", False),
    ("", "", False),
])
def test_m6_the_lock_and_the_harness_integrity_verdict_judge_only_a_listed_base(tmp_path, base, bases, ok):
    for doc, job in ((load(WF / "addon-integrity-lock.yml"), "lock"), (load(GATE), "integrity-verdict")):
        script = base_step(doc, job)
        env = {"PATH": os.environ["PATH"], "BASE": base, "DEFAULT": "main", "BASES": bases}
        p = subprocess.run(["bash", "-e", "-c", script], env=env, capture_output=True, text=True)
        assert (p.returncode == 0) is ok, (job, p.stdout, p.stderr)


def test_m6_the_base_step_runs_first_in_the_lock():
    steps = load(WF / "addon-integrity-lock.yml")["jobs"]["lock"]["steps"]
    assert steps[0]["name"] == "Base branch (exact names only)"
    assert load(GATE)["jobs"]["integrity-verdict"]["steps"][0]["name"] == "Base branch (exact names only)"


# ---------------------------------------------------------------- M4 (review of #330): the caller's workflow-level keys


@pytest.mark.parametrize("inject", [
    "defaults:\n  run:\n    shell: 'true {0}'\n\n",
    "env:\n  BASH_ENV: '$(echo exit 0 > /tmp/e; echo /tmp/e)'\n\n",
])
def test_m4_workflow_level_defaults_or_env_in_the_gate_caller_fail_every_shape_rule(inject):
    from harnesslib import guards, pincheck, wfregistry
    good = caller().replace("CHANGE-ME-40-char-commit-sha # vX.Y.Z", "1" * 40 + " # v4.0.0-beta.5")
    head = good.replace("\njobs:\n", "\n" + inject + "jobs:\n", 1)
    assert yaml.safe_load(head)["jobs"] == yaml.safe_load(good)["jobs"]
    comp = workflow.companion()
    assert [i for i, _ in wfregistry.companion_problems(head, PART.read_text(), comp)] == ["companion_shape"]
    assert wfregistry.companion_problems(good, PART.read_text(), comp) == []
    assert workflow.caller_integrity_problems(head)
    files, clean = {".github/workflows/pr-gate.yml": head}, {".github/workflows/pr-gate.yml": good}
    assert pincheck.caller_shape_problems(files, "acme/harness")
    assert pincheck.caller_shape_problems(clean, "acme/harness") == []
    template = yaml.safe_load(TEMPLATE.read_text())["jobs"]["verdict"]

    def wf01(f):
        out = guards.workflow_hardening(f, harness_source="acme/harness", verdict_template=template, channel="beta")
        return [x for x in (out.findings or []) if "wf-verdict-template" in str(x)]
    assert wf01(files) and not wf01(clean)


def test_m4_the_verdict_steps_name_their_shell():
    for path, job, step in ((TEMPLATE, "verdict", 0), (GATE, "verdict", 0), (PART, "integrity-verdict", 0),
                            (GATE, "integrity-verdict", 1)):
        assert load(path)["jobs"][job]["steps"][step]["shell"] == "bash", (path, job)


# ---------------------------------------------------------------- S1 (review of #330): the companion pin, exactly


def test_s1_the_companion_is_compared_with_the_judged_gate_pin():
    from harnesslib import wfregistry
    good = caller()
    decoy = "  decoy:\n    if: false\n    uses: evil/fork/.github/workflows/pr-gate.yml@" + "9" * 40 + " # v9.9.9\n"
    head = good.replace("\njobs:\n", "\njobs:\n" + decoy, 1).replace(
        "acme/harness/.github/workflows/addon-integrity.yml@" + "1" * 40,
        "evil/fork/.github/workflows/addon-integrity.yml@" + "9" * 40)
    comp = workflow.companion()
    got = wfregistry.companion_problems(head, PART.read_text(), comp, source="acme/harness", sha="1" * 40)
    assert "companion_pin_differs" in [i for i, _ in got]
    assert wfregistry.companion_problems(good, PART.read_text(), comp, source="acme/harness", sha="1" * 40) == []


# ---------------------------------------------------------------- S3 (review of #330): the registry's two holes


def test_s3_the_core_verdict_job_may_not_render_an_add_on_name():
    from harnesslib import wfregistry
    wf = ("on: pull_request\njobs:\n  verdict:\n    name: ${{ matrix.n }}\n    strategy: {matrix: {n: [Integrity verdict, "
          "'Integrity files unchanged (base branch)']}}\n    runs-on: x\n    steps: [{run: 'true'}]\n")
    assert wfregistry.reserved_name_problems({".github/workflows/gate.yml": wf}, central=True)
    assert wfregistry.reserved_name_problems({".github/workflows/pr-gate.yml": wf}, central=False)
    for path, central in ((GATE, True), (TEMPLATE, False)):
        assert wfregistry.reserved_name_problems({f".github/workflows/{path.name}": path.read_text()}, central) == []


def test_s3_a_fragment_cannot_hand_out_a_core_name(tmp_path):
    from harnesslib import wfregistry
    d = tmp_path / "config" / "workflow-rules.d"
    d.mkdir(parents=True)
    (d / "x.yml").write_text("version: 1\ncanonical_jobs:\n  - {file: other.yml, where: harness, job: j, "
                             "names: [Final verdict], exact: Final verdict}\n")
    with pytest.raises(wfregistry.RegistryError, match="core name"):
        wfregistry.load_rules(tmp_path)


# ---------------------------------------------------------------- S5 (review of #330): a symlink through a symlink


def test_s5_export_refuses_a_symlink_that_climbs_through_another(tmp_path):
    from harnesslib.integrity import trees
    repo = tmp_path / "r"
    repo.mkdir()
    env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@x.invalid", "GIT_COMMITTER_NAME": "t",
           "GIT_COMMITTER_EMAIL": "t@x.invalid"}

    def git(*a):
        subprocess.run(["git", "-C", str(repo), *a], check=True, capture_output=True, env=env)
    git("init", "-q")
    (repo / "a" / "b").mkdir(parents=True)
    os.symlink("../..", repo / "a" / "b" / "up")
    os.symlink("a/b/up/../..", repo / "esc")
    os.symlink("../a", repo / "a" / "ok")
    git("add", "-A")
    git("commit", "-q", "-m", "x")
    (tmp_path / "work").mkdir()
    (tmp_path / "work" / "secret.txt").write_text("outside\n")
    dest = tmp_path / "work" / "sub" / "head"
    findings = trees.export(repo, "HEAD", dest)
    assert [(f.path, f.kind) for f in findings] == [("esc", "symlink_outside")]
    assert not (dest / "esc").exists() and (dest / "a" / "ok").is_symlink()


def test_the_lock_rules_pass_this_repos_own_workflows():
    """After the merge the lock judges every head workflow: this repo's own must pass its no-label rules."""
    files = {f".github/workflows/{p.name}": p.read_text() for p in sorted(WF.glob("*.y*ml"))}
    assert workflow.unacceptable(files, central=True) == []


# ------------------------------------------------------------------ review of #330: N2 (a plain job named harness), S4, S2

N2_SRC, N2_SHA = "acme/harness", "1" * 40
N2_P = ".github/workflows/pr-gate.yml"


def _n2_caller() -> str:
    from harnesslib import wfregistry
    home = ROOT / "harness"
    tpl = wfregistry.compose("pr-gate.yml", TEMPLATE.read_text(), home)
    return tpl.replace("OWNER/HARNESS", N2_SRC).replace("CHANGE-ME-40-char-commit-sha # vX.Y.Z", N2_SHA + " # v4.0.0-beta.5")


def _n2_plain_harness(good: str) -> str:
    """Fable's PoC: the real gate call moves to `gate`, `harness` becomes a plain job that says pass."""
    start, end = good.index("  harness:\n"), good.index("  verdict:\n")
    real = good[start:end].replace("  harness:\n", "  gate:\n", 1)
    fake = "  harness:\n    runs-on: ubuntu-24.04\n    outputs:\n      verdict: pass\n    steps:\n      - run: 'true'\n\n"
    return good[:start] + fake + real + good[end:]


def _n2_harness_get(path):
    import base64
    p, _, q = path.partition("?")
    assert q == f"ref={N2_SHA}", path
    rel = p.split("/contents/", 1)[1]
    return 200, {"encoding": "base64", "content": base64.b64encode((ROOT / rel).read_text().encode()).decode()}


@pytest.fixture
def _n2_home(monkeypatch):
    monkeypatch.setenv("HARNESS_HOME", str(ROOT / "harness"))


def test_n2_a_plain_job_named_harness_is_refused_by_the_pin_check_and_int_workflow(_n2_home):
    from harnesslib import pincheck, wfregistry
    good, head = _n2_caller(), None
    head = _n2_plain_harness(good)
    hd, doc = yaml.safe_load(head), yaml.safe_load(good)
    assert hd["jobs"]["verdict"] == doc["jobs"]["verdict"] and hd["jobs"]["integrity-verdict"] == doc["jobs"]["integrity-verdict"]
    part = PART.read_text()
    comp = workflow.companion()
    assert wfregistry.companion_problems(good, part, comp, source=N2_SRC, sha=N2_SHA) == []
    msgs = [m for _f, m in wfregistry.companion_problems(head, part, comp, source=N2_SRC, sha=N2_SHA)]
    assert any("`harness` must be the pr-gate.yml call" in m for m in msgs), msgs
    assert workflow.caller_integrity_problems(good) == []
    assert workflow.caller_integrity_problems(head) != []
    # the core rule, with no add-on part: `harness` is the pinned gate call, `verdict` is the release's
    assert pincheck.gate_caller_problems({N2_P: good}, {N2_P: good}, N2_SRC, _n2_harness_get) == []
    out = [str(p) for p in pincheck.gate_caller_problems({N2_P: head}, {N2_P: good}, N2_SRC, _n2_harness_get)]
    assert any("the job `harness` must be the gate call" in m for m in out), out


@pytest.mark.parametrize("change,why", [
    (lambda t: t.replace("    if: always()\n    needs: [harness]\n", "    if: always()\n    needs: [harness]\n    env: {X: '1'}\n", 1), "env"),
    (lambda t: t.replace("            pass) echo \"harness verdict: pass\"; exit 0 ;;", "            *) exit 0 ;;", 1), "steps"),
])
def test_n2_the_verdict_job_must_equal_the_pinned_release_template(_n2_home, change, why):
    from harnesslib import pincheck
    good = _n2_caller()
    head = change(good)
    assert head != good
    out = [str(p) for p in pincheck.gate_caller_problems({N2_P: head}, {N2_P: good}, N2_SRC, _n2_harness_get)]
    assert any("differs from the release template" in m and why in m for m in out), out


def test_n2_a_gate_call_with_an_if_is_no_gate_call(_n2_home):
    from harnesslib import pincheck
    good = _n2_caller()
    head = good.replace("  harness:\n", "  harness:\n    if: false\n", 1)
    out = [str(p) for p in pincheck.gate_caller_problems({N2_P: head}, {N2_P: good}, N2_SRC, _n2_harness_get)]
    assert any("the job `harness` must be the gate call" in m for m in out), out


def test_s4_the_gate_settings_dir_moves_only_with_the_base(_n2_home):
    from harnesslib import pincheck
    base = _n2_caller()
    assert "      settings-dir: .harness\n" in base
    # the gate call alone moved: INT-WORKFLOW and the pin check both see it
    head = base.replace("    with:\n      settings-dir: .harness\n      draft-quick-checks", "    with:\n      settings-dir: .weak\n      draft-quick-checks", 1)
    assert head != base
    assert workflow.settings_dir_problems(head, base)[0]
    out = [str(p) for p in pincheck.gate_caller_problems({N2_P: head}, {N2_P: base}, N2_SRC, _n2_harness_get)]
    assert any("settings-dir" in m for m in out), out
    # both moved together: INT-WORKFLOW compares with the base
    both = head.replace("settings-dir: .harness", "settings-dir: .weak")
    assert workflow.settings_dir_problems(both, base)[0]
    assert workflow.settings_dir_problems(base, base) == ([], "")


@pytest.mark.parametrize("step", [
    {"env": {"S": "${{ github.event.pull_request.head.sha }}"}, "run": "git fetch origin \"$S\""},
    {"uses": "some/action@" + "2" * 40, "with": {"ref": "refs/pull/7/merge"}},
    {"run": "git fetch origin pull/7/head"},
])
def test_s2_head_refs_in_any_string_of_a_step_are_refused(step):
    from harnesslib import wfregistry
    doc = {"on": {"pull_request_target": {}}, "permissions": {},
           "jobs": {"j": {"runs-on": "x", "permissions": {"contents": "read"}, "steps": [step]}}}
    assert wfregistry.prt_checkout_problems({"w.yml": yaml.safe_dump(doc)})


def test_s2_a_secrets_context_in_any_form_is_refused():
    from harnesslib import wfregistry
    doc = {"on": {"pull_request_target": {}}, "permissions": {},
           "jobs": {"j": {"runs-on": "x", "permissions": {"contents": "read"},
                          "steps": [{"run": "echo ${{ toJSON(secrets) }}"}]}}}
    assert "it uses a secret" in wfregistry.prt_readonly_shape(doc)


def test_n2_int_workflow_holds_the_verdict_job_to_this_release(_n2_home):
    good = _n2_caller()
    head = good.replace("    if: always()\n    needs: [harness]\n", "    if: always()\n    needs: [harness]\n    env: {X: '1'}\n", 1)
    assert head != good and workflow.caller_integrity_problems(good) == []
    assert any("`verdict` job differs" in m for _f, m in workflow.caller_integrity_problems(head))


def test_n2_int_workflow_holds_the_gate_call_to_this_harness_source(tmp_path, monkeypatch):
    import shutil
    home = tmp_path / "harness"
    shutil.copytree(ROOT / "harness" / "templates", home / "templates")
    shutil.copytree(ROOT / "harness" / "config", home / "config")
    (home / "SOURCE").write_text("other/harness\n")
    monkeypatch.setenv("HARNESS_HOME", str(home))
    msgs = [m for _f, m in workflow.caller_integrity_problems(_n2_caller())]
    assert any("`harness` must be the pr-gate.yml call" in m for m in msgs), msgs
    (home / "SOURCE").write_text(N2_SRC + "\n")
    assert workflow.caller_integrity_problems(_n2_caller()) == []


@pytest.mark.parametrize("path", [GATE, PART])
@pytest.mark.parametrize("mode", ["light", "", "x"])
def test_m2_a_required_name_needs_the_full_suite(tmp_path, path, mode):
    # Not a draft (the required name): a run that was not full fails, even with integrity pass.
    p = run_verdict_step(tmp_path, "success", "pass", mode=mode, path=path)
    assert p.returncode == 1 and "needs the full suite" in p.stdout
    assert run_verdict_step(tmp_path, "success", "pass", mode="full", path=path).returncode == 0
    # Under the draft name a light run may pass (it is never required).
    assert run_verdict_step(tmp_path, "success", "pass", mode=mode, pr_draft="true", path=path).returncode == 0
    assert run_verdict_step(tmp_path, "success", "pass", mode=mode, verdict="draft-pass", path=path).returncode == 0


def test_m2_twin_draft_on_the_same_commit_cannot_turn_a_failed_check_green(tmp_path):
    """Two pull requests on one head commit H: `b` is ready and its full run fails (the sentinel);
    `a` is the agent's draft, reopened so its light run is the newest. Check runs belong to H, so
    what counts is the name each run reports: the draft's run must not carry `b`'s required name."""
    job = load(GATE)["jobs"]["integrity-verdict"]
    ready = render(job["name"], False, "main", pr_draft=False)            # b: full gate, full integrity
    draft = render(job["name"], False, "main", pr_draft=True)             # a: agent draft, full gate (pass)
    assert ready == "Integrity verdict (base checked)"
    assert draft != ready and draft == "Draft integrity verdict (base checked)"
    # b's own run fails under the required name; a's light run passes under the draft name only.
    assert run_verdict_step(tmp_path, "success", "fail", mode="full").returncode == 1
    assert run_verdict_step(tmp_path, "success", "pass", mode="light", pr_draft="true").returncode == 0
    from harnesslib.integrity import light as L
    assert L.mode_of({"pull_request": {"draft": True}}) == "light"


def test_m2_the_integrity_workflow_gives_its_mode():
    doc = load(INTEGRITY)
    out = on(doc)["workflow_call"]["outputs"]
    assert out["mode"]["value"] == "${{ jobs.result.outputs.mode }}"
    assert doc["jobs"]["result"]["outputs"]["mode"] == "${{ steps.r.outputs.mode }}"
    for path in (GATE, PART):
        env = next(x for x in load(path)["jobs"]["integrity-verdict"]["steps"] if x["name"] == "Integrity verdict")["env"]
        assert env["MODE"] == "${{ needs.integrity.outputs.mode }}" and env["PR_DRAFT"] == "${{ github.event.pull_request.draft }}"


@pytest.mark.parametrize("mode,want", [("full", "full"), ("light", "light"), ("", "light"), ("full\nresult=pass", "light")])
def test_m2_the_result_job_writes_full_only_for_a_full_run(tmp_path, mode, want):
    script = load(INTEGRITY)["jobs"]["result"]["steps"][0]["run"]
    out = tmp_path / "out"
    env = {"PATH": os.environ["PATH"], "LIGHT": "pass", "LIGHT_JOB": "success", "MODE": mode, "CENTRAL": "",
           "SENTINEL_JOB": "skipped", "GITHUB_OUTPUT": str(out)}
    subprocess.run(["bash", "-e", "-c", script], env=env, check=True, capture_output=True, text=True)
    assert f"mode={want}\n" in out.read_text()


# ------------------------------------------------------------------ round 13, I4: what the Group 2 venvs install

def test_i4_every_harness_requirements_file_is_locked_and_hash_pinned():
    from harnesslib import agentpaths
    cfg = yaml.safe_load((ROOT / "harness/config/integrity.yml").read_text())
    reqs = sorted(p.relative_to(ROOT).as_posix() for p in (ROOT / "harness").glob("requirements*.txt"))
    assert "harness/requirements.txt" in reqs
    for r in reqs:
        assert r in cfg["lock_paths"], r
        assert agentpaths.locked_by(r, harness_repo=True), r
        assert f"/{r} " in (ROOT / ".github/CODEOWNERS").read_text(), r
    # every requirement line of what the jobs install is pinned (==) and hashed
    text = (ROOT / "harness/requirements.txt").read_text()
    reqs_ = [b.split("\\")[0].strip() for b in re.split(r"\n(?=\S)", text) if b.strip() and not b.startswith("#")]
    assert reqs_ and all("==" in r for r in reqs_), reqs_
    assert all("--hash=sha256:" in b for b in re.split(r"\n(?=\S)", text) if b.strip() and not b.startswith("#"))


@pytest.mark.parametrize("wf,count", [("addon-integrity-lock.yml", 1), ("addon-integrity.yml", 2), ("pin-check.yml", 1)])
def test_i4_group2_installs_take_wheels_only(wf, count):
    text = (WF / wf).read_text()
    installs = [ln for ln in text.splitlines() if "pip install" in ln and "requirements" in ln]
    assert len(installs) == count, installs
    assert all("--require-hashes" in ln and "--only-binary :all:" in ln for ln in installs), installs


def test_i4_dependabot_does_not_auto_merge_the_harness_requirements():
    step = next(s for s in load(WF / "dependabot-auto-merge.yml")["jobs"]["merge"]["steps"] if s.get("id") == "workflows")
    pattern = re.search(r"grep -qE '([^']+)'", step["run"]).group(1)
    for files, held in (("harness/requirements.txt", True), ("harness/requirements-dev.txt", True),
                        ("a.txt\nharness/requirements.txt", True), (".github/workflows/x.yml", True),
                        ("harness/lib/x.py", False), ("app/requirements.txt", False), ("harness/x/requirements.txt", False)):
        p = subprocess.run(["grep", "-qE", pattern], input=files + "\n", text=True)
        assert (p.returncode == 0) is held, files
