"""4.0.0 FX-R5 group H, FIX5-9: the code prompt states the whole additive workflow rule, so the first try
is not a shape the push guard refuses (a protected_path stop: no retry by a go-ahead, an SI-1 alert). The
lists are read from the rule (agentworkflows), so a change to the rule fails here until the prompt says it."""
from __future__ import annotations

from pathlib import Path

from harnesslib import agentworkflows as AW

HARNESS = Path(__file__).resolve().parents[1]
CODE = (HARNESS / "selfimprove" / "prompts" / "code.md").read_text()


def test_every_allowed_key_trigger_and_permission_is_named():
    for key in (*AW.NEW_FILE_TOP, *AW.NEW_JOB_KEYS, *AW.NEW_STEP_KEYS, *AW.NEW_TRIGGERS):
        assert f"`{key}`" in CODE, key
    top = [k for k, v in AW.ALLOWED_PERMISSIONS.items() if v - {"none"}]
    for perm in top:
        best = "write" if "write" in AW.ALLOWED_PERMISSIONS[perm] else "read"
        assert f"`{perm}: {best}`" in CODE, perm


def test_the_starter_items_the_rule_refuses_are_named():
    for word in ("`concurrency`", "`workflow_dispatch`", "`packages`", "`category`", "`build-mode: none`"):
        assert word in CODE, word
    assert "workflow_dispatch" not in AW.NEW_TRIGGERS and "concurrency" not in AW.NEW_FILE_TOP
    assert "packages" not in AW.ALLOWED_PERMISSIONS
