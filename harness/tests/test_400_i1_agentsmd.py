"""4.0.0 group I1: the generated agent instructions block (plan 3.10). Like the guide's staleness
test, the block is rendered from the settings and compared with what the instruction files hold: a
change to app.yml, the check registry or the template makes it stale until --write runs again.
Synthetic repos only (tmp_path); nothing here writes into the harness checkout."""
from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from harnesslib import agentpaths, agentsmd
from harnesslib.selfimprove import health

HARNESS = Path(__file__).resolve().parents[1]
LIB = HARNESS / "lib"
RULE = "A failing check is fixed in the code, never in the check."
IMPORT_LINE = "@" + "AGENTS.md"     # a CLAUDE.md line that imports AGENTS.md (split: not an address)


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    for k in ("HARNESS_SETTINGS_DIR", "HARNESS_HOME", "HARNESS_REPO_ROOT"):
        monkeypatch.delenv(k, raising=False)


def _repo(tmp_path, app_yml: str | None = None, sln: str = "App.sln") -> Path:
    root = tmp_path / "repo"
    (root / "src").mkdir(parents=True)
    (root / "src" / sln).write_text("")
    (root / ".harness").mkdir()
    (root / ".harness" / "app.yml").write_text(app_yml if app_yml is not None else
                                               f"version: 1\nroot: src\nsolution: {sln}\ninfra_dir: none\n")
    return root


def _home(tmp_path) -> Path:
    """A copy of the parts of the harness tree render reads, so a test can change them."""
    home = tmp_path / "home"
    (home / "config").mkdir(parents=True)
    shutil.copy(HARNESS / "config" / "checks.yml", home / "config" / "checks.yml")
    shutil.copytree(HARNESS / "templates" / "agents", home / "templates" / "agents")
    return home


def _main(monkeypatch, home, root, **flags) -> int:
    monkeypatch.setenv("HARNESS_HOME", str(home))
    monkeypatch.setenv("HARNESS_REPO_ROOT", str(root))
    return agentsmd.main(argparse.Namespace(write=flags.get("write", False), check=flags.get("check", False)))


# ---------------------------------------------------------------- what the block says


def test_block_comes_from_the_settings_and_is_deterministic(tmp_path):
    root = _repo(tmp_path)
    text = agentsmd.render(HARNESS, root)
    assert text == agentsmd.render(HARNESS, root)
    assert str(tmp_path) not in text and agentsmd.BEGIN not in text and agentsmd.END not in text
    assert "`dotnet build src/App.sln`" in text and "`dotnet test src/App.sln`" in text
    assert RULE in text and "{{" not in text
    assert "Infrastructure code" not in text          # infra_dir: none


def test_checks_listed_are_the_gate_checks_a_product_repo_runs(tmp_path):
    from harnesslib.policy import load_registry
    reg = load_registry(HARNESS / "config" / "checks.yml")
    text = agentsmd.render(HARNESS, _repo(tmp_path))
    for c in reg.workflows["pr-gate"]:
        listed = f"- `{c.id}` " in text
        assert listed == (not c.planned and c.requires != "central"), c.id
    # checks of other workflows are not gate checks
    for c in reg.workflows["repo-nightly"]:
        assert f"- `{c.id}` " not in text


def test_planned_check_is_left_out_until_it_runs(tmp_path):
    # 4.0.0 (INT-B): no check is planned any more; plan one in the copy.
    home, root = _home(tmp_path), _repo(tmp_path)
    reg = home / "config" / "checks.yml"
    text = reg.read_text()
    assert "- { id: PR-10, " in text
    reg.write_text(text.replace("- { id: PR-10, ", "- { id: PR-10, planned: true, ", 1))
    from harnesslib.policy import load_registry
    planned = [c.id for c in load_registry(reg).workflows["pr-gate"] if c.planned]
    assert planned == ["PR-10"]
    assert "- `PR-10` " not in agentsmd.render(home, root)
    assert "- `PR-10` " in agentsmd.render(HARNESS, root)


def test_critical_paths_are_listed(tmp_path):
    root = _repo(tmp_path, "version: 1\nroot: src\nsolution: App.sln\ncritical_paths:\n"
                          "  - {name: payments, files: [\"Billing/**/*.cs\"]}\n")
    text = agentsmd.render(HARNESS, root)
    assert "critical:<name>" in text and "`payments`: `Billing/**/*.cs`" in text


def test_unreadable_app_yml_still_renders_a_generic_block(tmp_path):
    root = _repo(tmp_path, "version: 1\nroot: src\nsolution: Missing.sln\n")
    text = agentsmd.render(HARNESS, root)
    assert "`.harness/app.yml`" in text and "Missing.sln" not in text and RULE in text


def test_locked_paths_general_list_without_the_pattern_list(tmp_path, monkeypatch):
    monkeypatch.delattr(agentpaths, "LOCKED_PATTERNS", raising=False)
    text = agentsmd.render(HARNESS, _repo(tmp_path))
    assert "`.github/workflows/`" in text and "`AGENTS.md`" in text


def test_locked_paths_come_from_the_pattern_list_when_present(tmp_path, monkeypatch):
    monkeypatch.setattr(agentpaths, "LOCKED_PATTERNS", (".github/workflows/**", "**/suppressions.yml",
                                                        "harness/lib/harnesslib/botpr.py"), raising=False)
    text = agentsmd.render(HARNESS, _repo(tmp_path))
    assert "- `.github/workflows/**`" in text and "- `**/suppressions.yml`" in text
    assert "botpr.py" not in text                     # the harness repo's own paths: not in a product repo's block


def test_harness_repo_block_has_its_own_tests_and_checks(tmp_path, monkeypatch):
    root = _repo(tmp_path)
    (root / "harness" / "lib" / "harnesslib").mkdir(parents=True)
    (root / "harness" / "VERSION").write_text("0.0.0\n")
    monkeypatch.setattr(agentpaths, "LOCKED_PATTERNS", ("harness/lib/harnesslib/botpr.py",), raising=False)
    text = agentsmd.render(HARNESS, root)
    assert "python -m pytest" in text and "(the harness repo only)" in text and "botpr.py" in text


def test_template_is_generic(tmp_path):
    text = (HARNESS / "templates" / "agents" / "self-improve-agent.md").read_text()
    assert chr(0x2014) not in text and chr(0x2013) not in text
    assert set(__import__("re").findall(r"\{\{[A-Z]+\}\}", text)) == {
        "{{BUILD}}", "{{CRITICAL}}", "{{CHECKS}}", "{{LOCKED}}", "{{DRAFTS}}"}


# ---------------------------------------------------------------- write and check (the staleness round trip)


def test_write_then_check_is_current_and_health_agrees(tmp_path, monkeypatch):
    root = _repo(tmp_path)
    assert _main(monkeypatch, HARNESS, root, check=True) == 1          # no AGENTS.md yet
    assert _main(monkeypatch, HARNESS, root, write=True) == 0
    text = (root / "AGENTS.md").read_text()
    assert text.startswith(agentsmd.BEGIN) and text.rstrip().endswith(agentsmd.END)
    assert _main(monkeypatch, HARNESS, root, check=True) == 0
    assert health.stale_instructions(HARNESS, root) == ""
    assert agentsmd.write(HARNESS, root) == []                         # a second write changes nothing


def test_text_outside_the_markers_is_kept_byte_for_byte(tmp_path):
    root = _repo(tmp_path)
    before, after = "# Team notes\n\nOur own rules.\r\n", "\n## More\nkept\n"
    (root / "AGENTS.md").write_text(before + agentsmd.BEGIN + "\nold\n" + agentsmd.END + after, newline="")
    assert agentsmd.write(HARNESS, root) == ["AGENTS.md"]
    with open(root / "AGENTS.md", encoding="utf-8", newline="") as fh:
        text = fh.read()
    assert text.startswith(before + agentsmd.BEGIN) and text.endswith(agentsmd.END + after)
    assert agentsmd.stale(HARNESS, root) == []


def test_file_without_markers_gets_the_block_appended(tmp_path):
    root = _repo(tmp_path)
    (root / "AGENTS.md").write_text("# Ours\n")
    agentsmd.write(HARNESS, root)
    text = (root / "AGENTS.md").read_text()
    assert text.startswith("# Ours\n\n" + agentsmd.BEGIN)


@pytest.mark.parametrize("change", ["app", "template", "registry"])
def test_a_settings_change_makes_the_block_stale(tmp_path, monkeypatch, change, capsys):
    home, root = _home(tmp_path), _repo(tmp_path)
    agentsmd.write(home, root)
    assert agentsmd.stale(home, root) == []
    if change == "app":
        (root / "src" / "Other.sln").write_text("")
        (root / ".harness" / "app.yml").write_text("version: 1\nroot: src\nsolution: Other.sln\n")
    elif change == "template":
        t = home / "templates" / "agents" / "self-improve-agent.md"
        t.write_text(t.read_text().replace("### Rules", "### Rules\n\n- One more rule."))
    else:
        c = home / "config" / "checks.yml"
        c.write_text(c.read_text().replace('title: "Unit tests"', 'title: "Unit tests (renamed)"', 1))
    assert agentsmd.stale(home, root) == ["AGENTS.md: the agent instructions block is stale"]
    assert health.stale_instructions(home, root).startswith("the agent instructions block in AGENTS.md is stale")
    capsys.readouterr()
    assert _main(monkeypatch, home, root, check=True) == 1
    assert "agent_instructions_stale: AGENTS.md" in capsys.readouterr().out
    assert _main(monkeypatch, home, root, write=True) == 0
    assert _main(monkeypatch, home, root, check=True) == 0


def test_registry_change_is_really_in_the_copy(tmp_path):
    c = _home(tmp_path) / "config" / "checks.yml"
    assert 'title: "Unit tests"' in c.read_text()


@pytest.mark.parametrize("broken", [
    agentsmd.BEGIN + "\nx\n",                                       # begin without end
    "x\n" + agentsmd.END + "\n",                                    # end without begin
    agentsmd.END + "\n" + agentsmd.BEGIN + "\n",                    # wrong order
    (agentsmd.BEGIN + "\nx\n" + agentsmd.END + "\n") * 2,           # twice
])
def test_broken_markers_are_refused_and_nothing_is_written(tmp_path, monkeypatch, broken):
    root = _repo(tmp_path)
    (root / "CLAUDE.md").write_text("# fine\n")
    (root / "AGENTS.md").write_text(broken)
    assert _main(monkeypatch, HARNESS, root, write=True) == 2
    assert (root / "AGENTS.md").read_text() == broken and (root / "CLAUDE.md").read_text() == "# fine\n"
    assert any("broken" in p for p in agentsmd.stale(HARNESS, root))
    assert _main(monkeypatch, HARNESS, root, check=True) == 1


def test_claude_and_copilot_files_are_kept_current_when_they_exist(tmp_path):
    root = _repo(tmp_path)
    assert agentsmd.targets(root) == ["AGENTS.md"]
    (root / "CLAUDE.md").write_text("# Claude\n")
    (root / ".github").mkdir()
    (root / ".github" / "copilot-instructions.md").write_text("# Copilot\n")
    assert agentsmd.write(HARNESS, root) == ["AGENTS.md", "CLAUDE.md", ".github/copilot-instructions.md"]
    block = agentsmd.render(HARNESS, root).strip()
    for name in ("AGENTS.md", "CLAUDE.md", ".github/copilot-instructions.md"):
        assert agentsmd.block_of((root / name).read_text()).strip() == block
    (root / "CLAUDE.md").write_text("# Claude\n")                 # someone removed it again
    assert agentsmd.stale(HARNESS, root) == ["CLAUDE.md: has no generated agent instructions block"]


def test_claude_md_that_imports_agents_md_is_left_alone(tmp_path):
    root = _repo(tmp_path)
    text = "# Claude\n\n" + IMPORT_LINE + "\n"
    (root / "CLAUDE.md").write_text(text)
    assert agentsmd.write(HARNESS, root) == ["AGENTS.md"]
    assert (root / "CLAUDE.md").read_text() == text
    assert agentsmd.stale(HARNESS, root) == []


def test_flags(tmp_path, monkeypatch, capsys):
    root = _repo(tmp_path)
    assert _main(monkeypatch, HARNESS, root, write=True, check=True) == 2
    assert _main(monkeypatch, HARNESS, root) == 0
    assert RULE in capsys.readouterr().out and not (root / "AGENTS.md").exists()


def test_command_line(tmp_path):
    root = _repo(tmp_path)
    env = {k: v for k, v in os.environ.items() if not k.startswith(("HARNESS_", "GITHUB_"))}
    env.update(PYTHONPATH=str(LIB), HARNESS_HOME=str(HARNESS))

    def run(*args):
        return subprocess.run([sys.executable, "-m", "harnesslib", "agents-md", *args], env=env, cwd=str(root),
                              capture_output=True, text=True)
    p = run("--check")
    assert p.returncode == 1 and "agent_instructions_stale: AGENTS.md: missing" in p.stdout
    assert run("--write").returncode == 0
    p = run("--check")
    assert p.returncode == 0, p.stdout + p.stderr


def test_hx_selfimprove_fails_on_a_stale_block(tmp_path, monkeypatch):
    """HX-SELFIMPROVE (C1's health) reports agent_instructions_stale from this module's render."""
    root = _repo(tmp_path)
    assert health.stale_instructions(HARNESS, root).startswith("AGENTS.md has no generated agent instructions block")
    agentsmd.write(HARNESS, root)
    p = root / "AGENTS.md"
    p.write_text(p.read_text().replace(RULE, "A failing check may be switched off."))
    assert health.stale_instructions(HARNESS, root).startswith("the agent instructions block in AGENTS.md is stale")


def test_a_crash_is_could_not_run_not_stale(tmp_path, monkeypatch):
    root = _repo(tmp_path)
    home = _home(tmp_path)
    (home / "templates" / "agents" / "self-improve-agent.md").unlink()
    assert _main(monkeypatch, home, root, check=True) == 2


def test_r13_m4_the_check_fix_hint_names_harness_repo_root(tmp_path, monkeypatch, capsys):
    """Review r13 M4: run from a harness clone, the fix command must write the product repo's files."""
    import shlex
    root = _repo(tmp_path)
    assert _main(monkeypatch, _home(tmp_path), root, check=True) == 1
    out = capsys.readouterr().out
    want = f"HARNESS_REPO_ROOT={shlex.quote(str(root.resolve()))} python -m harnesslib agents-md --write"
    assert f"AGENTS.md: missing (run {want})" in out and f"run {want} and merge the change" in out, out
