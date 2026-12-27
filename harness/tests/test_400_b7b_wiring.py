"""4.0.0-beta.7, the beta group, PR B: how the beta run is wired.

beta.yml is fixed: one job, "Beta checks (beta)", contents and packages read only, no secret, no id-token, every
step unable to fail the job. The gate's policy job outputs `beta-count`; the caller's `beta` job (gate.yml here,
the core caller part in a product repo) runs only after the gate passed with "pass", never on a draft, and is
skipped at 0. Nothing needs it. The companion fragment is optional: a caller may leave the part out, and one
that holds it is held to the part and the gate's pin. "Beta checks (beta)" is a reserved name."""
from __future__ import annotations

import base64
from pathlib import Path

import pytest
import yaml

from harnesslib import guards, pincheck, wfregistry

ROOT = Path(__file__).resolve().parents[2]
WF = ROOT / ".github" / "workflows"
BETA = WF / "beta.yml"
GATE = WF / "gate.yml"
PR_GATE = WF / "pr-gate.yml"
TEMPLATE = ROOT / "harness" / "templates" / "caller" / "pr-gate.yml"
PART = ROOT / "harness" / "templates" / "caller" / "parts" / "beta.yml"
SRC, SHA = "acme/harness", "1" * 40
CONDITION = ("${{ github.event_name == 'pull_request' && !github.event.pull_request.draft && "
             "needs.harness.outputs.verdict == 'pass' && needs.harness.outputs.beta-count != '' && "
             "needs.harness.outputs.beta-count != '0' }}")


def load(p: Path) -> dict:
    return yaml.safe_load(p.read_text())


def _companion() -> wfregistry.Companion:
    return next(c for c in wfregistry.load_companions(ROOT / "harness") if c.id == "beta")


def _caller(beta_sha: str = SHA, version: str = "v4.0.0-beta.7", drop_beta: bool = False) -> str:
    t = wfregistry.compose("pr-gate.yml", TEMPLATE.read_text(), ROOT / "harness").replace("OWNER/HARNESS", SRC)
    t = t.replace("beta.yml@CHANGE-ME-40-char-commit-sha", f"beta.yml@{beta_sha}")
    t = t.replace("CHANGE-ME-40-char-commit-sha # vX.Y.Z", f"{SHA} # {version}").replace("# vX.Y.Z", f"# {version}")
    if drop_beta:
        doc = yaml.safe_load(t)
        del doc["jobs"]["beta"]
        t = yaml.safe_dump(doc, sort_keys=False)
    return t


def _harness_get(path):
    p, _, q = path.partition("?")
    assert q == f"ref={SHA}", path
    rel = p.split("/contents/", 1)[1]
    return 200, {"encoding": "base64", "content": base64.b64encode((ROOT / rel).read_text().encode()).decode()}


# ---------------------------------------------------------------- beta.yml


def test_beta_workflow_is_one_read_only_job_with_no_secret():
    wf = load(BETA)
    assert set(wf[True]) == {"workflow_call"} and "secrets" not in (wf[True]["workflow_call"] or {})
    assert wf["permissions"] == {} and list(wf["jobs"]) == ["beta"]
    job = wf["jobs"]["beta"]
    assert job["name"] == "Beta checks (beta)" and job["timeout-minutes"] == 10
    assert job["permissions"] == {"contents": "read", "packages": "read"}
    assert job["if"] == "github.event_name == 'pull_request' && !github.event.pull_request.draft"
    assert job["continue-on-error"] is True
    text = BETA.read_text()
    assert "secrets." not in text and "id-token" not in text.split("\njobs:", 1)[1]
    assert "  HARNESS_IMAGE: '' # harness-image\n" in text       # the release pins it (pin-image.sh)


def test_beta_workflow_can_never_fail_its_job():
    steps = load(BETA)["jobs"]["beta"]["steps"]
    assert steps[0]["uses"].startswith("actions/checkout@") and steps[0]["with"]["persist-credentials"] is False
    for s in steps[2:-1]:
        assert s.get("continue-on-error") is True, s.get("name")
    last = steps[-1]
    assert last["if"] == "always()" and "exit" not in last["run"] and "harnesslib" not in last["run"]
    run = next(s for s in steps if "betarun run" in str(s.get("run")))
    assert "env" not in run and "GH_TOKEN" not in str(run)        # no token in the step that starts the containers
    assert next(s for s in steps if s.get("id") == "harness")["env"]["GH_TOKEN"] == "${{ github.token }}"
    up = next(s for s in steps if "upload-artifact" in str(s.get("uses")))
    assert up["with"]["name"] == "beta-results"


# ---------------------------------------------------------------- beta-count from the policy job


def test_pr_gate_outputs_beta_count_from_the_policy_job_and_never_a_result():
    wf = load(PR_GATE)
    assert wf[True]["workflow_call"]["outputs"]["beta-count"]["value"] == "${{ jobs.policy.outputs.beta-count }}"
    pol = wf["jobs"]["policy"]
    assert pol["outputs"]["beta-count"] == "${{ steps.beta-count.outputs.count || '0' }}"
    steps = pol["steps"]
    i = next(n for n, s in enumerate(steps) if s.get("id") == "beta-count")
    s = steps[i]
    assert s["continue-on-error"] is True and s["run"] == 'python -m harnesslib.betarun count --github-output "$GITHUB_OUTPUT"'
    assert "harness-out" not in s["run"]
    assert i < next(n for n, x in enumerate(steps) if x.get("id") == "digest")
    harness = next(n for n, x in enumerate(steps) if x.get("id") == "harness")
    assert harness < i


# ---------------------------------------------------------------- the caller's beta job


def test_gate_and_the_part_run_beta_after_a_passing_ready_gate_with_no_secret():
    gate = load(GATE)["jobs"]["beta"]
    part = load(PART)["jobs"]["beta"]
    for job in (gate, part):
        assert job["needs"] == ["harness", "verdict"] and job["if"] == CONDITION
        assert job["permissions"] == {"contents": "read", "packages": "read"} and "secrets" not in job
        assert job["name"] == "Beta checks" and job["with"] == {"settings-dir": ".harness"}
    assert gate["uses"] == "./.github/workflows/beta.yml"
    assert part["uses"] == "OWNER/HARNESS/.github/workflows/beta.yml@CHANGE-ME-40-char-commit-sha"
    assert {k: v for k, v in gate.items() if k != "uses"} == {k: v for k, v in part.items() if k != "uses"}


@pytest.mark.parametrize("path", [GATE, PR_GATE, TEMPLATE])
def test_no_job_needs_the_beta_job(path):
    doc = load(path)
    for jid, job in (doc.get("jobs") or {}).items():
        needs = job.get("needs") or []
        assert "beta" not in ([needs] if isinstance(needs, str) else needs), jid


def test_install_callers_adds_the_beta_job_pinned_like_the_gate():
    from harnesslib import install
    text = TEMPLATE.read_text().replace("OWNER/HARNESS", "acme/h").replace(
        "CHANGE-ME-40-char-commit-sha # vX.Y.Z", "1" * 40 + " # v4.0.0-beta.7")
    assert "\n  beta:\n" not in text
    added = install._add_parts("pr-gate.yml", text, ROOT / "harness", "acme/h", "1" * 40, "4.0.0-beta.7", {"pr-gate.yml"})
    assert "acme/h/.github/workflows/beta.yml@" + "1" * 40 + " # v4.0.0-beta.7" in added
    assert yaml.safe_load(added)["jobs"]["beta"]["if"] == CONDITION


# ---------------------------------------------------------------- the optional companion


def test_the_beta_companion_is_optional():
    c = _companion()
    assert (c.caller, c.workflow, c.call_job, c.part, c.from_, c.optional) == (
        "pr-gate.yml", "beta.yml", "beta", "templates/caller/parts/beta.yml", "4.0.0-beta.7", True)
    assert all(not x.optional for x in wfregistry.load_companions(ROOT / "harness") if x.id != "beta")
    assert "beta.yml" in wfregistry.companion_workflows(ROOT / "harness")


@pytest.mark.parametrize("value", ["yes", 1, None])
def test_optional_must_be_true_or_false(tmp_path, value):
    d = tmp_path / "config" / "companion-calls.d"
    d.mkdir(parents=True)
    (d / "x.yml").write_text(yaml.safe_dump({"version": 1, "companions": {"x": {
        "caller": "pr-gate.yml", "workflow": "x.yml", "call_job": "x", "part": "templates/caller/parts/x.yml",
        "from": "4.0.0", "optional": value}}}))
    with pytest.raises(wfregistry.RegistryError, match="optional"):
        wfregistry.load_companions(tmp_path)


def test_a_caller_without_the_beta_job_passes_and_one_with_it_is_held_to_the_part_and_pin():
    comp, part = _companion(), PART.read_text()
    assert wfregistry.companion_problems(_caller(drop_beta=True), part, comp, source=SRC, sha=SHA) == []
    assert wfregistry.companion_problems(_caller(), part, comp, source=SRC, sha=SHA) == []
    got = wfregistry.companion_problems(_caller(beta_sha="2" * 40), part, comp, source=SRC, sha=SHA)
    assert [i for i, _ in got] == ["companion_pin_differs"]
    loose = _caller().replace("needs.harness.outputs.verdict == 'pass' && ", "")
    assert [i for i, _ in wfregistry.companion_problems(loose, part, comp, source=SRC, sha=SHA)] == ["companion_shape"]
    secrets = _caller().replace("    uses: acme/harness/.github/workflows/beta.yml@",
                                "    secrets: inherit\n    uses: acme/harness/.github/workflows/beta.yml@")
    assert [i for i, _ in wfregistry.companion_problems(secrets, part, comp, source=SRC, sha=SHA)] == ["companion_shape"]


def test_the_pin_check_holds_a_beta_job_to_the_gate_pin_and_accepts_none(monkeypatch):
    monkeypatch.setenv("HARNESS_HOME", str(ROOT / "harness"))
    comps = [_companion()]
    p = ".github/workflows/pr-gate.yml"
    assert pincheck.companion_called({p: _caller()}, SRC, _harness_get, comps) == []
    assert pincheck.companion_called({p: _caller(drop_beta=True)}, SRC, _harness_get, comps) == []
    out = [str(x) for x in pincheck.companion_called({p: _caller(beta_sha="2" * 40)}, SRC, _harness_get, comps)]
    assert len(out) == 1 and "companion_pin_differs" in out[0]


def test_wf01_judges_a_beta_job_only_when_the_caller_holds_it(monkeypatch):
    monkeypatch.setenv("HARNESS_HOME", str(ROOT / "harness"))
    p = ".github/workflows/pr-gate.yml"
    assert [x for x in guards.companion_caller_problems({p: _caller(drop_beta=True)}) if "beta" in str(x)] == []
    bad = guards.companion_caller_problems({p: _caller().replace("!github.event.pull_request.draft && ", "")})
    assert any(x.rule == "wf-companion-caller" and "the `beta` job differs" in str(x) for x in bad)


# ---------------------------------------------------------------- the reserved name


def test_beta_checks_beta_is_reserved_for_the_beta_workflow_job_only():
    rules = wfregistry.load_rules(ROOT / "harness")
    assert "Beta checks (beta)" in rules.reserved
    files = guards.read_tree(ROOT, ".github/workflows/*.yml")
    assert wfregistry.reserved_name_problems(files, central=True, rules=rules) == []
    fake = "on: pull_request\njobs:\n  x:\n    name: Beta checks (beta)\n    runs-on: ubuntu-24.04\n    steps:\n      - run: 'true'\n"
    for central in (True, False):
        got = wfregistry.reserved_name_problems({".github/workflows/other.yml": fake}, central=central, rules=rules)
        assert got and "Beta checks (beta)" in got[0]
    renamed = BETA.read_text().replace("name: Beta checks (beta)", "name: Beta checks (beta) extra")
    got = wfregistry.reserved_name_problems({".github/workflows/beta.yml": renamed}, central=True, rules=rules)
    assert got and "exactly 'Beta checks (beta)'" in got[0]
    # The caller's own job name never holds it, in either caller.
    for path in (GATE, PART):
        assert "Beta checks (beta)" not in load(path)["jobs"]["beta"]["name"]


def test_wf01_accepts_this_repo_with_the_beta_workflow():
    out = guards.workflow_hardening(guards.read_tree(ROOT, ".github/workflows/*.yml"), harness_source="")
    assert out.status == "PASS", [str(f) for f in (out.findings or [])]
