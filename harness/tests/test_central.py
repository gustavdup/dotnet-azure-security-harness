"""The central harness: reusable workflows, the product templates and what WF-01 asks of a product repo."""
from pathlib import Path

import yaml

from harnesslib import guards as G
from harnesslib import policy as P
from harnesslib import updates as U
from harnesslib import versions as V

ROOT = Path(__file__).resolve().parents[2]
TPL = ROOT / "harness" / "templates"
SRC = "example-owner/dotnet-security-harness"
SHA = "0123456789abcdef0123456789abcdef01234567"
REUSABLE = ("pr-gate", "nightly-estate", "advisory-watch", "codeql", "dependabot-auto-merge")


def _callers(sha=SHA, owner="example-owner"):
    out = {}
    for f in sorted((TPL / "caller").glob("*.yml")):
        text = f.read_text().replace("OWNER/", f"{owner}/").replace("CHANGE-ME-40-char-commit-sha", sha)
        out[f".github/workflows/{f.name}"] = text
    return out


def _on(doc):
    return doc.get("on", doc.get(True))


def test_every_reusable_workflow_is_callable_and_inputs_match_the_callers():
    for name in REUSABLE:
        doc = yaml.safe_load((ROOT / ".github" / "workflows" / f"{name}.yml").read_text())
        call = _on(doc)["workflow_call"] or {}
        caller = yaml.safe_load((TPL / "caller" / f"{name}.yml").read_text())
        job = caller["jobs"]["harness"]
        assert job["uses"].startswith(f"OWNER/dotnet-security-harness/.github/workflows/{name}.yml@")
        assert set(job.get("with") or {}) <= set(call.get("inputs") or {}), name
        assert set(job.get("secrets") or {}) <= set(call.get("secrets") or {}), name


def test_reusable_workflows_need_no_local_action_and_pin_the_image_on_one_marked_line():
    for name in REUSABLE:
        text = (ROOT / ".github" / "workflows" / f"{name}.yml").read_text()
        assert "./.github/actions/" not in text, name
        if name != "codeql":
            assert text.count("# harness-image\n") == 1 and "HARNESS_HOME" in text, name


def test_the_callers_pass_wf01_as_a_product_repo():
    o = G.workflow_hardening(_callers(), harness_source=SRC)
    assert o.status == "PASS", o.detail


def test_wf01_refuses_a_branch_another_source_a_local_gate_and_the_test_image_input():
    files = _callers(sha="main")
    o = G.workflow_hardening(files, harness_source=SRC)
    assert o.status == "FAIL" and "a branch or tag" in o.detail
    o = G.workflow_hardening(_callers(owner="someone-else"), harness_source=SRC)
    assert "not the approved harness source" in o.detail and "no workflow calls" in o.detail
    files = _callers()
    files[".github/workflows/pr-gate.yml"] = files[".github/workflows/pr-gate.yml"].replace(
        f"{SRC}/.github/workflows/pr-gate.yml@{SHA}", "./.github/workflows/my-gate.yml")
    assert "calls a local workflow" in G.workflow_hardening(files, harness_source=SRC).detail
    files = _callers()
    files[".github/workflows/pr-gate.yml"] = files[".github/workflows/pr-gate.yml"].replace(
        "      settings-dir: .harness", "      settings-dir: .harness\n      harness-image: ghcr.io/x/y:1@sha256:" + "a" * 64)
    assert "sets harness-image" in G.workflow_hardening(files, harness_source=SRC).detail


def test_the_harness_repo_itself_is_not_held_to_the_product_rules():
    files = {f".github/workflows/{n}.yml": (ROOT / ".github" / "workflows" / f"{n}.yml").read_text() for n in REUSABLE}
    assert G.workflow_hardening(files).status == "PASS"


def test_settings_templates_load_and_dependabot_follows_updates():
    s = TPL / "settings"
    P.load_rollout(s / "rollout.yml")
    P.load_suppressions(s / "suppressions.yml", P.load_rollout(s / "rollout.yml").today())
    assert U.sync_problems(s / "updates.yml", TPL / "dependabot" / "dependabot.yml") == []
    rollout = yaml.safe_load((s / "rollout.yml").read_text())
    for b in rollout["baselines"].values():
        assert b["file"].startswith(".harness/baselines/") and (s / "baselines" / Path(b["file"]).name).is_file()
    assert "HX-SELFTEST" not in rollout["gates"]
    guard = yaml.safe_load((s / "guard.yml").read_text())
    assert set(guard) <= {"version", "harness_anonymous_allowlist", "key_file_allowlist"}


def test_product_inventory_tracks_the_harness_release_and_the_sdk(tmp_path):
    comps = V.load_inventory(ROOT / "harness" / "config" / "versions.product.yml")
    assert {c.id for c in comps} == {"@harness", "dotnet-sdk"}
    harness = next(c for c in comps if c.id == "@harness")
    harness.id = SRC
    wf = tmp_path / ".github" / "workflows"
    wf.mkdir(parents=True)
    for name, text in _callers().items():
        (tmp_path / name).write_text(text.replace("# vX.Y.Z", "# v3.0.0"))
    pins = V.resolve_pins(tmp_path, harness, V.scan_usage(tmp_path))
    assert [(p.version, p.problem) for p in pins] == [("3.0.0", "")] or [(p.version, p.problem) for p in pins] == [("v3.0.0", "")]


def test_the_caller_verdict_reads_the_harness_verdict_output():
    doc = yaml.safe_load((ROOT / ".github" / "workflows" / "pr-gate.yml").read_text())
    assert set(_on(doc)) == {"workflow_call"}       # one run per pull request: through a caller only
    assert "jobs.verdict.outputs.result" in _on(doc)["workflow_call"]["outputs"]["verdict"]["value"]
    for f in (TPL / "caller" / "pr-gate.yml", ROOT / ".github" / "workflows" / "gate.yml"):
        v = yaml.safe_load(f.read_text())["jobs"]["verdict"]
        assert v["name"] == "verdict" and v["needs"] == ["harness"] and v["if"] == "always()"
        assert "needs.harness.outputs.verdict" in str(v["steps"])
        assert "needs.harness.outputs.fixit-summary" in str(v["steps"]) and "GITHUB_STEP_SUMMARY" in str(v["steps"])
        assert "continue-on-error" not in v
    outs = _on(doc)["workflow_call"]["outputs"]
    assert "jobs.verdict.outputs.summary" in outs["fixit-summary"]["value"]
    assert "jobs.verdict.outputs.notes" in outs["fixit-notes"]["value"]


def test_job_links_match_jobs_run_through_a_caller():
    from harnesslib import prcomment as PC
    api = lambda m, path: (200, {"jobs": [{"name": "harness / Harness self-test", "html_url": "u"}]})  # noqa: E731
    assert PC.job_urls(api, "o/r", "1", "1")["Harness self-test"] == "u"


def test_pin_image_sets_the_marked_line_in_each_reusable_workflow(tmp_path):
    import shutil
    import subprocess
    shutil.copytree(ROOT / ".github" / "workflows", tmp_path / ".github" / "workflows")
    ref = "ghcr.io/o/dotnet-security-harness:3.0.0@sha256:" + "a" * 64
    pin = ROOT / "harness" / "bin" / "pin-image.sh"
    bad = subprocess.run(["bash", str(pin), "ghcr.io/o/x:3.0.0"], cwd=tmp_path, capture_output=True, text=True)
    assert bad.returncode != 0                      # a tag without a digest is refused
    done = subprocess.run(["bash", str(pin), ref], cwd=tmp_path, capture_output=True, text=True)
    assert done.returncode == 0, done.stderr
    for name in ("pr-gate", "nightly-estate", "advisory-watch", "dependabot-auto-merge"):
        doc = yaml.safe_load((tmp_path / ".github" / "workflows" / f"{name}.yml").read_text())
        assert doc["env"]["HARNESS_IMAGE"] == "${{ inputs.harness-image || '" + ref + "' }}"
