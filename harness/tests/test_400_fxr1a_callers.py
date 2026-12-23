"""4.0.0 fix group FX-R1a: SI-1 (the product caller passes the self-improvement secrets by name) and
DOCS-1 (the documented GitHub App permissions cover every permission the workflow mints)."""
from __future__ import annotations

import re
from pathlib import Path

import yaml

from harnesslib import guards as G

ROOT = Path(__file__).resolve().parents[2]
WF = ROOT / ".github" / "workflows" / "self-improve.yml"
CALLER = ROOT / "harness" / "templates" / "caller" / "self-improve.yml"
SRC = "acme/dotnet-azure-security-harness"
SHA = "a" * 40


def _doc(path: Path) -> dict:
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def _on(doc: dict) -> dict:
    return doc.get("on", doc.get(True))


# --------------------------------------------------------------------------- SI-1


def test_the_caller_passes_every_declared_secret_by_name():
    declared = set(_on(_doc(WF))["workflow_call"]["secrets"])
    job = _doc(CALLER)["jobs"]["harness"]
    passed = job.get("secrets")
    assert isinstance(passed, dict), "the caller must pass the secrets by name (never inherit, never none)"
    assert set(passed) == declared
    for name, value in passed.items():
        assert re.fullmatch(r"\$\{\{\s*secrets\." + re.escape(name) + r"\s*\}\}", str(value)), (name, value)


def test_the_caller_never_inherits_secrets():
    for job in _doc(CALLER)["jobs"].values():
        assert job.get("secrets") != "inherit"


def test_the_caller_with_its_secrets_still_passes_wf01():
    text = CALLER.read_text().replace("OWNER/HARNESS", SRC)
    text = text.replace("CHANGE-ME-40-char-commit-sha # vX.Y.Z", f"{SHA} # v4.0.0")
    gate = (ROOT / "harness" / "templates" / "caller" / "pr-gate.yml").read_text()
    gate = gate.replace("OWNER/HARNESS", SRC).replace("CHANGE-ME-40-char-commit-sha # vX.Y.Z", f"{SHA} # v4.0.0")
    tpl = yaml.safe_load((ROOT / "harness" / "templates" / "caller" / "pr-gate.yml").read_text())["jobs"]["verdict"]
    o = G.workflow_hardening({"pr-gate.yml": gate, "self-improve.yml": text}, harness_source=SRC,
                             verdict_template=tpl, channel="stable")
    assert o.status == "PASS", o.detail


# --------------------------------------------------------------------------- DOCS-1

APP_DOCS = {
    "SETUP-GUIDE": ROOT / "harness" / "docs" / "SETUP-GUIDE.md",
    "TO-CONFIGURE": ROOT / "harness" / "docs" / "TO-CONFIGURE.md",
    "SELF-IMPROVEMENT": ROOT / "harness" / "docs" / "SELF-IMPROVEMENT.md",
}
# The permission input name of actions/create-github-app-token, as the docs spell it.
DOC_NAME = {"contents": "Contents", "pull-requests": "Pull requests", "issues": "Issues", "actions": "Actions",
            "workflows": "Workflows", "metadata": "Metadata",
            # si-secret-alerts (the missed-secret detector, group L)
            "secret-scanning-alerts": "Secret scanning alerts"}


def _minted() -> set:
    out = set()
    for job in _doc(WF)["jobs"].values():
        for st in job.get("steps") or []:
            if "create-github-app-token" in str(st.get("uses", "")):
                out |= {k[len("permission-"):] for k in (st.get("with") or {}) if k.startswith("permission-")}
    return out


def _app_passage(text: str) -> str:
    """The sentences that describe the harness GitHub App's permissions."""
    keep = []
    for para in re.split(r"\n\s*\n", text):
        flat = " ".join(para.split())
        # One sentence, list item or table cell at a time: a neighbouring token (cloud agent,
        # drills) that names Actions must not stand in for the App.
        for part in re.split(r"(?<=[.;])\s+(?=[A-Z])|\s+-\s+|\s\|\s", flat):
            if re.search(r"\bApp\b", part) and "Pull requests" in part and "Contents" in part:
                keep.append(part)
    return "\n".join(keep)


def test_the_workflow_mints_only_permissions_the_docs_can_name():
    assert _minted() <= set(DOC_NAME), _minted() - set(DOC_NAME)


def test_every_doc_lists_every_permission_the_workflow_mints():
    minted = _minted()
    assert {"contents", "pull-requests", "issues", "actions", "workflows"} <= minted
    for doc, path in APP_DOCS.items():
        passage = _app_passage(path.read_text(encoding="utf-8"))
        assert passage, f"{doc}: no passage names the App's permissions"
        for perm in sorted(minted):
            assert DOC_NAME[perm] in passage, f"{doc}: the App permission {DOC_NAME[perm]} is not documented"
