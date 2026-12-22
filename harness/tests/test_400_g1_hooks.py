"""4.0.0 group G1: the agent hook templates (plan 4.2, belt not control): one lock list, both agents'
input formats, deny on unreadable input, allow everything else."""
from __future__ import annotations

import ast
import json
import subprocess
import sys
from pathlib import Path

import pytest

from harnesslib import agentpaths

HOOKS = Path(__file__).resolve().parents[1] / "selfimprove" / "hooks"
SCRIPT = HOOKS / "harness-guard.py"


def hook(payload, agent="copilot", raw=None):
    p = subprocess.run([sys.executable, "-I", str(SCRIPT), "--agent", agent], input=raw if raw is not None else json.dumps(payload),
                       capture_output=True, text=True, timeout=20)
    return p.returncode, p.stdout


def test_pattern_list_is_the_agentpaths_list():
    tree = ast.parse(SCRIPT.read_text())
    copy = next(ast.literal_eval(n.value) for n in tree.body if isinstance(n, ast.Assign)
                and getattr(n.targets[0], "id", "") == "LOCKED_PATTERNS")
    assert tuple(copy) == agentpaths.LOCKED_PATTERNS


def test_hook_uses_the_standard_library_only():
    tree = ast.parse(SCRIPT.read_text())
    mods = {a.name.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
    mods |= {n.module.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
    assert mods <= {"fnmatch", "json", "os", "re", "sys"}


@pytest.mark.parametrize("payload", [
    {"toolName": "edit", "toolArgs": json.dumps({"path": ".github/workflows/x.yml"})},
    {"toolName": "create", "toolArgs": {"path": "AGENTS.md", "file_text": "x"}},
    {"toolName": "str_replace_editor", "toolArgs": {"command": "str_replace", "path": ".harness/rollout.yml"}},
    {"toolName": "bash", "toolArgs": {"command": "echo x > .github/CODEOWNERS"}},
    {"toolName": "bash", "toolArgs": {"command": "sed -i 's/a/b/' .harness/suppressions.yml"}},
    {"tool_name": "edit", "tool_input": {"filePath": ".claude/settings.json"}},
])
def test_copilot_denies_locked_paths(payload):
    rc, out = hook(payload)
    assert rc == 2
    d = json.loads(out)
    assert d["permissionDecision"] == "deny" and "agent-locked" in d["permissionDecisionReason"]


@pytest.mark.parametrize("payload", [
    {"tool_name": "Edit", "tool_input": {"file_path": "src/CLAUDE.md", "old_string": "a", "new_string": "b"}},
    {"tool_name": "Write", "tool_input": {"file_path": ".github/hooks/x.json", "content": "{}"}},
    {"tool_name": "Bash", "tool_input": {"command": "rm .harness/self-improve.yml"}},
    {"tool_name": "MultiEdit", "tool_input": {"file_path": ".GITHUB/Workflows/A.yml", "edits": []}},
])
def test_claude_denies_locked_paths(payload, tmp_path):
    rc, out = hook(payload, "claude")
    assert rc == 2
    assert json.loads(out)["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_absolute_path_inside_the_repo_is_checked(tmp_path):
    payload = {"tool_name": "Write", "cwd": str(tmp_path), "tool_input": {"file_path": str(tmp_path / ".github/workflows/a.yml")}}
    assert hook(payload, "claude")[0] == 2


@pytest.mark.parametrize("payload", [
    {"toolName": "edit", "toolArgs": {"path": "src/App/Program.cs"}},
    {"toolName": "view", "toolArgs": {"path": ".github/workflows/x.yml"}},
    {"toolName": "bash", "toolArgs": {"command": "cat .github/workflows/x.yml"}},
    {"toolName": "bash", "toolArgs": {"command": "dotnet test > out.txt"}},
    {"tool_name": "Read", "tool_input": {"file_path": "AGENTS.md"}},
    {"tool_name": "Edit", "tool_input": {"file_path": "tests/App.Tests/ATests.cs"}},
])
def test_everything_else_is_allowed(payload):
    assert hook(payload) == (0, "")
    assert hook(payload, "claude") == (0, "")


@pytest.mark.parametrize("raw", ["garbage", "[1, 2]", ""])
def test_unreadable_input_is_denied(raw):
    rc, out = hook(None, raw=raw)
    if raw == "":
        assert rc == 0            # an empty event names no tool and no path
    else:
        assert rc == 2 and json.loads(out)["permissionDecision"] == "deny"


def test_templates():
    cop = json.loads((HOOKS / "copilot-hooks.json").read_text())
    assert cop["version"] == 1
    entry = cop["hooks"]["preToolUse"][0]
    assert entry["type"] == "command" and "harness-guard.py --agent copilot" in entry["bash"]
    assert entry["timeoutSec"] <= 30
    cl = json.loads((HOOKS / "claude-settings.json").read_text())
    pre = cl["hooks"]["PreToolUse"][0]
    assert "Edit" in pre["matcher"] and "Bash" in pre["matcher"]
    assert "harness-guard.py\" --agent claude" in pre["hooks"][0]["command"]
    deny = cl["permissions"]["deny"]
    for pat in agentpaths.LOCKED_PATTERNS:
        for tool in ("Edit", "Write"):
            assert any(d.lower() in (f"{tool}({pat})".lower(), f"{tool}(./{pat})".lower()) for d in deny), (tool, pat)
