"""4.0.0-beta.7, the beta group, PR A: the registry schema and loader.

CheckDef gains stage, mode and warn_until (with added, issue, runner). load_registry reads checks.yml, the core
fragments (harness/config/checks.d/<id>.yml) and the beta fragments (harness/beta/checks.d/<id>.yml): add-only,
the folder decides the stage, a beta check is always full and never has a warn window. A beta check is never
expected by any verdict and its result in a gate artifact is refused (HX-RESULTS). A core warn_until gives an
unlisted check warn-until; a rollout.yml line wins; the lock table wins over both. No behaviour change: the
verdict is identical with and without a beta fragment.
"""
import ast
from dataclasses import replace
from datetime import date, datetime, timezone
from pathlib import Path

import pytest
import yaml

from harnesslib import aggregate as A
from harnesslib import checktable
from harnesslib import policy as P
from harnesslib import result as R

from test_aggregate import PR_IDS, _baselines

NOW = datetime(2026, 12, 14, 10, 0, tzinfo=timezone.utc)
LIB = Path(__file__).resolve().parents[1] / "lib" / "harnesslib"

BETA = {"id": "BETA-EXAMPLE", "name": "Example beta check", "owner": "[Security owner]", "stage": "beta",
        "mode": "full", "added": "2026-12-20", "issue": 400, "runner": "module",
        "title": "Example beta check", "protects": "An example", "tool": "harness", "group": "Code"}
CORE = {"id": "PR-77-EXAMPLE", "workflow": "pr-gate", "name": "Example core check", "owner": "[Dev lead]",
        "card": "code-finding", "job": "semgrep", "mode": "light", "title": "Example core check",
        "protects": "An example", "tool": "harness", "group": "Code", "internal": False}


def _write(folder: Path, entry: dict, name: str | None = None) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    f = folder / f"{name or entry['id']}.yml"
    f.write_text(yaml.safe_dump(entry, sort_keys=False))
    return f


def _beta_dir(config_dir: Path) -> Path:
    return config_dir.parent / "beta" / "checks.d"


def _core_dir(config_dir: Path) -> Path:
    return config_dir / "checks.d"


def _load(config_dir):
    return P.load_registry(config_dir / "checks.yml")


# ---------------------------------------------------------------- defaults


def test_the_shipped_registry_is_all_core_with_no_beta_and_no_warn_until():
    reg = P.load_registry(Path(checktable.CHECKS))
    every = [c for cs in reg.workflows.values() for c in cs]
    assert every and all(c.stage == "core" for c in every)
    assert reg.beta == {} and reg.warn_until() == {} and reg.sources == {}
    assert all(c.runner == "" and c.added is None and c.issue is None for c in every)


def test_checkdef_defaults():
    c = P.CheckDef(id="X", name="X", owner="o")
    assert (c.stage, c.mode, c.warn_until, c.added, c.issue, c.runner) == ("core", "full", None, None, None, "")


def test_a_missing_folder_is_no_fragments(config_dir):
    assert not _core_dir(config_dir).exists() and not _beta_dir(config_dir).exists()
    reg = _load(config_dir)
    assert reg.beta == {} and reg.sources == {}


# ---------------------------------------------------------------- what a fragment adds


def test_a_core_fragment_adds_a_check_to_its_workflow(config_dir):
    f = _write(_core_dir(config_dir), CORE)
    reg = _load(config_dir)
    c = reg.find("PR-77-EXAMPLE")
    assert c is not None and c.stage == "core" and c.mode == "light" and reg.workflow_of(c.id) == "pr-gate"
    assert reg.owners("pr-gate")["PR-77-EXAMPLE"] == "semgrep"
    assert "PR-77-EXAMPLE" in {x.id for x in reg.expected("pr-gate", "pull_request", {})}
    assert reg.sources["PR-77-EXAMPLE"] == str(f)
    # The generated tables list it (a core check), never a beta one.
    _write(_beta_dir(config_dir), BETA)
    ids = {c["id"] for c in checktable.load(config_dir / "checks.yml")}
    assert "PR-77-EXAMPLE" in ids and "BETA-EXAMPLE" not in ids


def test_a_beta_fragment_is_kept_apart_and_never_expected(config_dir):
    _write(_beta_dir(config_dir), BETA)
    reg = _load(config_dir)
    c = reg.beta["BETA-EXAMPLE"]
    assert (c.stage, c.mode, c.added, c.issue, c.runner) == ("beta", "full", date(2026, 12, 20), 400, "module")
    assert reg.beta_ids() == {"BETA-EXAMPLE"}
    assert reg.find("BETA-EXAMPLE") is None and reg.workflow_of("BETA-EXAMPLE") is None
    for wf in reg.workflows:
        for event in ("pull_request", "push", "schedule"):
            for tiers in ({}, {"central": True, "code_security": True, "secret_protection": True}):
                assert "BETA-EXAMPLE" not in {x.id for x in reg.expected(wf, event, tiers)}
        assert "BETA-EXAMPLE" not in reg.owners(wf)
    assert "BETA-EXAMPLE" not in reg.planned()


def test_beta_roots_can_be_given(tmp_path, config_dir):
    _write(tmp_path / "team" / "beta" / "checks.d", BETA)
    reg = P.load_registry(config_dir / "checks.yml", beta_roots=[tmp_path / "team" / "beta"])
    assert reg.beta_ids() == {"BETA-EXAMPLE"}


# ---------------------------------------------------------------- refusals


def _beta(**kw):
    e = dict(BETA)
    for k, v in kw.items():
        if v is None:
            e.pop(k, None)
        else:
            e[k] = v
    return e


def _core(**kw):
    e = dict(CORE)
    for k, v in kw.items():
        if v is None:
            e.pop(k, None)
        else:
            e[k] = v
    return e


@pytest.mark.parametrize("entry, msg", [
    (_beta(stage=None), "Write `stage: beta`"),
    (_beta(stage="core"), "a file under a beta root is a beta check"),
    (_beta(stage="later"), "stage must be core or beta"),
    (_beta(mode=None), "Write `mode: full`"),
    (_beta(mode="light"), "Write `mode: full`"),
    (_beta(warn_until="2027-01-10"), "warn_until is not allowed on a beta check"),
    (_beta(job="semgrep"), "job is not allowed on a beta check"),
    (_beta(requires="central"), "requires is not allowed on a beta check"),
    (_beta(workflow="pr-gate"), "workflow is not allowed on a beta check"),
    (_beta(added=None), "a beta check needs added"),
    (_beta(issue=None), "a beta check needs issue"),
    (_beta(runner=None), "a beta check needs runner"),
    (_beta(runner="shell"), "runner must be one of module, semgrep, checkov"),
    (_beta(issue="soon"), "issue must be an issue number"),
    (_beta(added="tomorrow"), "is not a YYYY-MM-DD date"),
    (_beta(owner=None), "needs an id and an owner"),
    (_beta(surprise=1), "unknown key(s) surprise"),
    (_beta(id="PR-01"), "PR-01 is already defined in checks.yml (pr-gate)"),
])
def test_a_bad_beta_fragment_is_refused(config_dir, entry, msg):
    _write(_beta_dir(config_dir), entry, name=entry.get("id") or "BETA-EXAMPLE")
    with pytest.raises(P.PolicyError, match=msg.replace("(", r"\(").replace(")", r"\)").replace("`", ".")):
        _load(config_dir)


@pytest.mark.parametrize("entry, msg", [
    (_core(stage="beta"), "A beta check is its own file in harness/beta/checks.d"),
    (_core(workflow=None), "workflow must name a workflow section of checks.yml"),
    (_core(workflow="no-such-workflow"), "workflow must name a workflow section of checks.yml"),
    (_core(runner="module"), "runner is only for a beta check"),
    (_core(mode="quick"), "mode must be light or full"),
    (_core(id="PR-04"), "PR-04 is already defined in checks.yml (pr-gate)"),
    (_core(id="EST-01"), "EST-01 is already defined in checks.yml (repo-nightly)"),
    (_core(skip_allowlist=[{"check": "PR-01", "reason": "x", "expires": "2027-01-01"}]),
     "workflow sections and skip_allowlist stay in checks.yml"),
    (_core(scope="repo"), "workflow sections and skip_allowlist stay in checks.yml"),
    (_core(warn_until="2027-01-10"), "warn_until needs added"),
    (_core(added="2026-12-01", warn_until="2027-03-02"), "more than 90 days after added 2026-12-01. Write `warn_until: 2027-03-01`"),
])
def test_a_bad_core_fragment_is_refused(config_dir, entry, msg):
    _write(_core_dir(config_dir), entry, name=entry["id"])
    with pytest.raises(P.PolicyError, match=msg.replace("(", r"\(").replace(")", r"\)").replace("`", ".")):
        _load(config_dir)


def test_a_fragment_file_is_named_after_its_check(config_dir):
    _write(_beta_dir(config_dir), BETA, name="something-else")
    with pytest.raises(P.PolicyError, match="Rename it to BETA-EXAMPLE.yml"):
        _load(config_dir)


def test_an_id_is_defined_once_across_every_folder(config_dir, tmp_path):
    _write(_core_dir(config_dir), _core(id="BETA-EXAMPLE"))
    _write(_beta_dir(config_dir), BETA)
    with pytest.raises(P.PolicyError, match="BETA-EXAMPLE is already defined in config/checks.d/BETA-EXAMPLE.yml"):
        _load(config_dir)
    # two beta roots
    (_core_dir(config_dir) / "BETA-EXAMPLE.yml").unlink()
    _write(tmp_path / "team" / "beta" / "checks.d", BETA)
    with pytest.raises(P.PolicyError, match="already defined in beta/checks.d/BETA-EXAMPLE.yml"):
        P.load_registry(config_dir / "checks.yml", beta_roots=[config_dir.parent / "beta", tmp_path / "team" / "beta"])


@pytest.mark.parametrize("name", ["README.md", "BETA-EXAMPLE.yaml", "sub"])
def test_anything_but_a_yml_file_in_a_fragment_folder_is_refused(config_dir, name):
    d = _beta_dir(config_dir)
    d.mkdir(parents=True)
    (d / name).mkdir() if name == "sub" else (d / name).write_text("x: 1\n")
    with pytest.raises(P.PolicyError, match="holds plain <id>.yml files only"):
        _load(config_dir)


def test_a_symlinked_fragment_is_refused(config_dir, tmp_path):
    real = _write(tmp_path / "elsewhere", BETA)
    d = _beta_dir(config_dir)
    d.mkdir(parents=True)
    (d / "BETA-EXAMPLE.yml").symlink_to(real)
    with pytest.raises(P.PolicyError, match="holds plain <id>.yml files only"):
        _load(config_dir)


def _edit_checks(config_dir, cid, **kw):
    f = config_dir / "checks.yml"
    doc = yaml.safe_load(f.read_text())
    for body in doc["workflows"].values():
        for c in body.get("checks") or []:
            if c["id"] == cid:
                c.update(kw)
    f.write_text(yaml.safe_dump(doc, sort_keys=False))


@pytest.mark.parametrize("cid, kw, msg", [
    ("PR-10", {"stage": "beta"}, "A beta check is its own file in harness/beta/checks.d"),
    ("PR-10", {"mode": "sometimes"}, "mode must be light or full"),
    ("PR-10", {"runner": "module"}, "runner is only for a beta check"),
    ("PR-10", {"warn_until": "2027-01-10"}, "warn_until needs added"),
    ("PR-10", {"added": "2026-12-01", "warn_until": "2027-03-02"}, "more than 90 days after added"),
    ("PR-04", {"added": "2026-12-01", "warn_until": "2027-01-10"}, "warn_until is not allowed for PR-04: it always blocks"),
    ("PR-01", {"added": "2026-12-01", "warn_until": "2027-01-10"}, "warn_until is not allowed for PR-01: its new findings always block"),
])
def test_checks_yml_entries_are_held_to_the_same_rules(config_dir, cid, kw, msg):
    _edit_checks(config_dir, cid, **kw)
    with pytest.raises(P.PolicyError, match=msg):
        _load(config_dir)


# ---------------------------------------------------------------- warn_until


def test_a_core_warn_until_gives_an_unlisted_check_warn_until(config_dir):
    _write(_core_dir(config_dir), _core(added="2026-12-10", warn_until="2027-01-10"))
    reg = _load(config_dir)
    assert reg.warn_until() == {"PR-77-EXAMPLE": date(2027, 1, 10)}
    r = P.load_rollout(config_dir / "rollout.yml", NOW, registry=reg)
    g = r.gate("PR-77-EXAMPLE")
    assert (g.kind, g.until) == ("warn-until", date(2027, 1, 10))
    assert g.decide("FAIL", 1, 0, date(2027, 1, 9)) == "warn" and g.decide("FAIL", 1, 0, date(2027, 1, 10)) == "block"
    # Without the registry's date the same unlisted check blocks.
    assert P.load_rollout(config_dir / "rollout.yml", NOW, registry=P.Registry({}, {})).gate("PR-77-EXAMPLE").kind == "block"


def test_a_rollout_line_wins_over_warn_until(config_dir):
    _write(_core_dir(config_dir), _core(added="2026-12-10", warn_until="2027-01-10"))
    f = config_dir / "rollout.yml"
    f.write_text(f.read_text().replace("\ngates:\n", "\ngates:\n  PR-77-EXAMPLE: { mode: block }\n", 1))
    r = P.load_rollout(f, NOW, registry=_load(config_dir))
    assert r.gate("PR-77-EXAMPLE").kind == "block"


def test_the_lock_table_wins_over_a_registry_date():
    # load_registry refuses it; Rollout.gate never applies one either (defence in depth).
    r = P.Rollout(0.0, {}, P.Gate("default", "block"), registry_until={"PR-04": date(2027, 1, 1), "PR-01": date(2027, 1, 1),
                                                                         "PR-10": date(2027, 1, 1)})
    assert r.gate("PR-04").kind == "block" and r.gate("PR-01").kind == "block"
    assert r.gate("PR-10").kind == "warn-until"


def test_the_hardcoded_defaults_come_before_the_registry_date():
    # Order in Rollout.gate: rollout.yml, the built-in unlisted defaults, then the registry date, then agent-added.
    r = P.Rollout(0.0, {}, P.Gate("default", "block"),
                  registry_until={"PR-07-DOCKER": date(2027, 1, 1), "X-1": date(2027, 1, 5)},
                  agent_added={"X-1": date(2027, 2, 1)})
    assert r.gate("PR-07-DOCKER").until == P.UNLISTED_DATED["PR-07-DOCKER"][0]
    g = r.gate("X-1")
    assert (g.kind, g.until) == ("warn-until", date(2027, 1, 5))


def test_load_rollout_reads_the_harness_registry_by_default(config_dir):
    # The shipped registry has no warn_until, so nothing changes for any check.
    r = P.load_rollout(config_dir / "rollout.yml", NOW)
    assert r.registry_until == {}


def _fail_core(tmp_path, config_dir):
    res = tmp_path / "res"
    for cid in PR_IDS:
        R.finish(res, cid, "PASS", "ok", 1, 1)
    R.finish(res, "PR-77-EXAMPLE", "FAIL", "new_findings", 0, 1, new_findings=1)
    return res


def test_both_sides_of_a_pull_request_use_the_registry_date(tmp_path, config_dir):
    _write(_core_dir(config_dir), _core(added="2026-12-10", warn_until="2027-01-10"))
    res = _fail_core(tmp_path, config_dir)
    base = P.parse_base_rollout(yaml.safe_load((config_dir / "rollout.yml").read_text()))
    v = A.aggregate(res, config_dir, "pr-gate", "pull_request", {}, now=NOW, repo_root=_baselines(config_dir),
                    base_rollout=base)
    row = next(r for r in v.rows if r.check_id == "PR-77-EXAMPLE")
    assert row.outcome == "WARN" and row.mode == "warn-until:2027-01-10", row
    assert v.exit_code == 0 and not v.mode_changes


# ---------------------------------------------------------------- no behaviour change


@pytest.mark.parametrize("central", [True, False])
@pytest.mark.parametrize("fail", [None, "PR-04", "PR-10"])
def test_the_verdict_is_identical_with_and_without_a_beta_fragment(tmp_path, config_dir, central, fail):
    res = tmp_path / "res"
    for cid in PR_IDS:
        if cid == fail:
            R.finish(res, cid, "FAIL", "new_findings", 0, 1, new_findings=1)
        else:
            R.finish(res, cid, "PASS", "ok", 1, 1)
    root = _baselines(config_dir)

    def verdict():
        return A.aggregate(res, config_dir, "pr-gate", "pull_request", {"central": central}, now=NOW, repo_root=root).to_json()
    without = verdict()
    _write(_beta_dir(config_dir), BETA)
    _write(_beta_dir(config_dir), _beta(id="BETA-SECOND", runner="semgrep"))
    assert len(_load(config_dir).beta) == 2
    assert verdict() == without


def test_the_nightly_verdict_is_identical_with_and_without_a_beta_fragment(tmp_path, config_dir):
    from test_aggregate import NIGHTLY_REQUIRED
    res = tmp_path / "res"
    for cid in NIGHTLY_REQUIRED:
        R.finish(res, cid, "PASS", "ok", 1, 1)
    root = _baselines(config_dir)
    without = A.aggregate(res, config_dir, "repo-nightly", "schedule", {}, now=NOW, repo_root=root).to_json()
    _write(_beta_dir(config_dir), BETA)
    assert A.aggregate(res, config_dir, "repo-nightly", "schedule", {}, now=NOW, repo_root=root).to_json() == without


# ---------------------------------------------------------------- a beta result in a gate artifact


def test_a_beta_result_in_flat_results_is_refused(tmp_path, config_dir):
    _write(_beta_dir(config_dir), BETA)
    res = tmp_path / "res"
    for cid in PR_IDS:
        R.finish(res, cid, "PASS", "ok", 1, 1)
    R.finish(res, "BETA-EXAMPLE", "PASS", "ok", 1, 1)
    v = A.aggregate(res, config_dir, "pr-gate", "pull_request", {}, now=NOW, repo_root=_baselines(config_dir))
    assert v.exit_code == 1
    row = next(r for r in v.rows if r.check_id == "HX-RESULTS")
    assert row.outcome == "BLOCK" and "result for beta check BETA-EXAMPLE" in row.detail
    assert "BETA-EXAMPLE" not in v.unexpected and not any(r.check_id == "BETA-EXAMPLE" for r in v.rows)
    # Without the fragment the same file is only an unexpected result (ignored), as before.
    (_beta_dir(config_dir) / "BETA-EXAMPLE.yml").unlink()
    v = A.aggregate(res, config_dir, "pr-gate", "pull_request", {}, now=NOW, repo_root=_baselines(config_dir))
    assert v.exit_code == 0 and v.unexpected == ["BETA-EXAMPLE"]


def test_a_beta_result_in_a_job_artifact_is_refused(tmp_path, config_dir):
    _write(_beta_dir(config_dir), BETA)
    res = tmp_path / "res"
    job = res / "harness-results-secrets"
    for cid in ("PR-04", "PR-04-KEYS"):
        R.finish(job, cid, "PASS", "ok", 1, 1)
    R.finish(job, "BETA-EXAMPLE", "PASS", "ok", 1, 1)
    v = A.aggregate(res, config_dir, "pr-gate", "pull_request", {}, now=NOW, repo_root=_baselines(config_dir),
                    digests={"secrets": R.results_digest(job)}, draft=True)
    assert v.exit_code == 1
    assert "result for beta check BETA-EXAMPLE in the artifact of job secrets" in " ".join(v.errors)
    assert not any("unexpected result BETA-EXAMPLE" in e for e in v.errors)


def test_refuse_beta_leaves_everything_else_alone():
    results = {"PR-04": object()}
    errs = ["unexpected result OTHER in the artifact of job secrets"]
    assert A.refuse_beta(results, list(errs), frozenset()) == errs
    assert A.refuse_beta(results, list(errs), frozenset({"BETA-X"})) == errs and set(results) == {"PR-04"}


# ---------------------------------------------------------------- core never imports beta code


def test_no_core_module_imports_betachecks():
    bad = []
    for f in sorted(LIB.rglob("*.py")):
        tree = ast.parse(f.read_text(encoding="utf-8"))
        for n in ast.walk(tree):
            names = []
            if isinstance(n, ast.Import):
                names = [a.name for a in n.names]
            elif isinstance(n, ast.ImportFrom):
                names = [n.module or ""] + [a.name for a in n.names]
            elif isinstance(n, ast.Call) and getattr(n.func, "attr", getattr(n.func, "id", "")) in ("import_module", "__import__"):
                names = [a.value for a in n.args if isinstance(a, ast.Constant) and isinstance(a.value, str)]
            if any(x == "betachecks" or x.startswith("betachecks.") or ".betachecks" in x for x in names):
                bad.append(f"{f.relative_to(LIB)}:{n.lineno}")
        if "betachecks" in f.read_text(encoding="utf-8"):
            bad.append(f"{f.relative_to(LIB)}: names betachecks")
    assert not bad, bad
