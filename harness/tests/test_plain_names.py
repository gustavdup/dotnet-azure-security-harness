"""3.3 plain names: workflow names, run names and job display names (display only; ids and keys stay)."""
import re
from pathlib import Path

import yaml

from harnesslib import guards as G
from harnesslib import prcomment as PC

ROOT = Path(__file__).resolve().parents[2]
WF = ROOT / ".github" / "workflows"
TPL = ROOT / "harness" / "templates" / "caller"
SRC = "example-owner/dotnet-azure-security-harness"
SHA = "0123456789abcdef0123456789abcdef01234567"

WORKFLOW_NAMES = {
    "gate": "Security gate: harness repo (pull requests and main)",
    "pr-gate": "Security gate (shared, called by product repos)",
    "repo-nightly": "Repo nightly check (main, settings, updates)",
    "repo-watch": "Repo advisories watch (every 4 hours)",
    # 3.4.0: the estate jobs, harness repo only (no caller template).
    "estate-github": "Estate nightly check (GitHub, harness repo)",
    "estate-azure": "Estate nightly check (Azure, harness repo)",
    "estate-watch": "Estate advisories watch (every 4 hours, harness repo)",
    "codeql": "CodeQL code scan",
    "dependabot-auto-merge": "Dependabot auto-merge (optional)",
}
# Workflows that run by hand or only in the harness repo: a plain name, no run name of their own.
MANUAL_WORKFLOW_NAMES = {
    "full-scan": "Full security scan (shared, called by product repos)",
    "full-scan-harness": "Full security scan: harness repo (run by hand)",
    "release": "Release a harness version (harness repo only)",
    "ghcr-cleanup": "Clean up test images (harness repo only)",
}
# A product repo sees its caller's name, so the caller templates keep a name without "shared".
TEMPLATE_NAMES = {
    "pr-gate": "Security gate (pull requests and main)",
    "full-scan": "Full security scan (run by hand)",
}
PR_GATE_JOBS = {
    "secrets": "Secrets and private keys in code",
    "semgrep": "Code security scan (injection, unsafe patterns)",
    "build-test": "Build, vulnerable packages and unit tests",
    "security-tests": "Security tests (access, tenants, secrets)",
    "iac": "Azure infrastructure settings",
    "policy": "Pipeline safety and .NET version",
    "selftest": "Harness self-test (this repo only)",
    "dependency-review": "New dependencies review (needs GitHub Code Security)",
    "verdict": "Results and fix-it summary",
    "comment": "Post results to the pull request",
    "notify": "Send alerts (main branch only)",
}
# Fields a run name may read: nothing a pull request author writes (title, branch, body).
RUN_NAME_FIELDS = {"github.event_name", "github.event.pull_request.number", "github.event.pull_request.draft",
                   "github.ref_name"}
# 3.4.0: compared only (is the base the default branch? then "full checks"), never shown in the title.
RUN_NAME_COMPARED = {"github.event.pull_request.base.ref", "github.event.repository.default_branch"}


def _doc(path):
    return yaml.safe_load(path.read_text())


def _on(doc):
    return doc.get("on", doc.get(True))


def test_workflow_names_are_plain_in_the_harness_and_the_caller_templates():
    for stem, name in {**WORKFLOW_NAMES, **MANUAL_WORKFLOW_NAMES}.items():
        assert _doc(WF / f"{stem}.yml")["name"] == name, stem
        if (TPL / f"{stem}.yml").exists():
            assert _doc(TPL / f"{stem}.yml")["name"] == TEMPLATE_NAMES.get(stem, name), stem


def test_job_ids_stay_and_display_names_are_plain():
    jobs = _doc(WF / "pr-gate.yml")["jobs"]
    assert set(PR_GATE_JOBS) <= set(jobs), "job ids are configuration keys and never change"
    for jid, name in PR_GATE_JOBS.items():
        assert jobs[jid]["name"] == name, jid
    gate = _doc(WF / "gate.yml")["jobs"]
    assert gate["build"]["name"] == "Build the harness image (this repo only)"
    for path in (WF / "gate.yml", TPL / "pr-gate.yml"):
        jobs = _doc(path)["jobs"]
        assert set(jobs) >= {"harness", "verdict"} and jobs["harness"]["name"] == "Security checks", path


def test_the_prcomment_job_map_matches_the_workflow_job_names():
    names = {j.get("name") for j in _doc(WF / "pr-gate.yml")["jobs"].values()}
    assert set(PC.CHECK_JOB.values()) <= names, set(PC.CHECK_JOB.values()) - names


def test_run_names_read_only_safe_fields():
    for stem in WORKFLOW_NAMES:
        for path in (WF / f"{stem}.yml", TPL / f"{stem}.yml"):
            if not path.exists():
                continue
            doc = _doc(path)
            events = set(_on(doc))
            if events == {"workflow_call"}:
                continue          # pr-gate: a called workflow's run takes the caller's run name
            rn = doc.get("run-name")
            assert isinstance(rn, str) and rn.strip(), path
            used = set(re.findall(r"github\.[A-Za-z_.]+", rn))
            assert used <= RUN_NAME_FIELDS | RUN_NAME_COMPARED, (path, used - RUN_NAME_FIELDS - RUN_NAME_COMPARED)
            for f in RUN_NAME_COMPARED & used:
                assert re.search(r"github\.event\.pull_request\.base\.ref == github\.event\.repository\.default_branch &&",
                                 rn) and rn.count(f) == 1, (path, f)
            assert not re.search(r"title|head_ref|head\.ref|body|label|inputs\.|vars\.|env\.|secrets\.", rn), path


def test_gate_run_name_tells_draft_and_full_runs_apart():
    for path in (WF / "gate.yml", TPL / "pr-gate.yml"):
        rn = _doc(path)["run-name"]
        assert "Security gate: PR #{0} ({1})" in rn and "'draft quick checks'" in rn and "'full checks'" in rn
        assert "github.event.pull_request.number" in rn and "github.event.pull_request.draft" in rn


def _callers():
    return {f".github/workflows/{f.name}": f.read_text().replace("OWNER/HARNESS", "example-owner/dotnet-azure-security-harness").replace(
        "CHANGE-ME-40-char-commit-sha", SHA) for f in sorted(TPL.glob("*.yml"))}


def test_wf01_and_wf02_accept_run_name():
    tpl = _doc(TPL / "pr-gate.yml")["jobs"]["verdict"]
    callers = _callers()
    assert all("\nrun-name: " in t for p, t in callers.items() if not p.endswith("full-scan.yml"))
    o = G.workflow_hardening(callers, harness_source=SRC, verdict_template=tpl)
    assert o.status == "PASS", o.detail
    central = {f".github/workflows/{p.name}": p.read_text() for p in sorted(WF.glob("*.yml"))}
    o = G.workflow_hardening(central)
    assert o.status == "PASS", o.detail
