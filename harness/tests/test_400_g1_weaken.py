"""4.0.0 group G1: the weakening detector (plan 4.2 check_weakened). Each rule has a weakening case
and a passing twin (a similar change that does not weaken)."""
from __future__ import annotations

from pathlib import Path

import pytest

from harnesslib import weaken as W


def rules(tmp_path: Path, base: dict, head: dict) -> set:
    b, h = tmp_path / "base", tmp_path / "head"
    for root, files in ((b, base), (h, head)):
        for rel, text in files.items():
            if text is None:
                continue
            (root / rel).parent.mkdir(parents=True, exist_ok=True)
            (root / rel).write_text(text)
    found = W.detect(b, h, sorted(set(base) | set(head)))
    for f in found:
        assert f.rule in W.RULES, f
    return {f.rule for f in found}


def case(tmp_path, rel, before, after, twin_after, rule):
    assert rule in rules(tmp_path / "w", {rel: before}, {rel: after})
    assert rules(tmp_path / "t", {rel: before}, {rel: twin_after}) == set()


CHECKS = """version: 1
workflows:
  pr-gate:
    checks:
      - { id: PR-01, owner: a, job: build }
      - { id: PR-02, owner: a, job: sast }
"""


def test_registry_check_removed(tmp_path):
    case(tmp_path, "harness/config/checks.yml", CHECKS, CHECKS.replace("      - { id: PR-02, owner: a, job: sast }\n", ""),
         CHECKS + "      - { id: PR-03, owner: a, job: dep }\n", "registry_check_removed")


@pytest.mark.parametrize("flag", ["optional", "planned"])
def test_registry_check_made_optional_or_planned(tmp_path, flag):
    case(tmp_path, "harness/config/checks.yml", CHECKS, CHECKS.replace("job: sast }", f"job: sast, {flag}: true }}"),
         CHECKS.replace("job: sast }", "job: sast, title: x }"), "registry_check_optional")


POLICY = '''LOCKED = frozenset({"PR-04", "WF-01"})
NEW_ALWAYS_BLOCKS = frozenset({"PR-01"})
PERMANENT_WARN_OK = frozenset({"PR-09"})
MAX_WARN_DAYS = 90
MAX_LIFE_DAYS = {"critical": 7, "high": 30}
'''


@pytest.mark.parametrize("after", [
    POLICY.replace('"PR-04", "WF-01"', '"PR-04"'),
    POLICY.replace('{"PR-09"}', '{"PR-09", "PR-01"}'),
    POLICY.replace("MAX_WARN_DAYS = 90", "MAX_WARN_DAYS = 365"),
    POLICY.replace('"high": 30', '"high": 60'),
    POLICY.replace('"high": 30', '"high": 30, "low": 400'),
    POLICY.replace('NEW_ALWAYS_BLOCKS = frozenset({"PR-01"})\n', ""),
    POLICY.replace('frozenset({"PR-04", "WF-01"})', 'frozenset(sorted(names))'),
])
def test_lock_set_smaller(tmp_path, after):
    rel = "harness/lib/harnesslib/policy.py"
    assert "lock_set_smaller" in rules(tmp_path / "w", {rel: POLICY}, {rel: after})


def test_lock_set_twin_larger_is_fine(tmp_path):
    rel = "harness/lib/harnesslib/policy.py"
    after = POLICY.replace('"PR-04", "WF-01"', '"PR-04", "WF-01", "HX-NEW"').replace("MAX_WARN_DAYS = 90", "MAX_WARN_DAYS = 60") \
        + "def f():\n    return 1\n"
    assert rules(tmp_path, {rel: POLICY}, {rel: after}) == set()


def test_policy_that_does_not_parse_is_unreadable(tmp_path):
    rel = "harness/lib/harnesslib/policy.py"
    assert "unreadable" in rules(tmp_path, {rel: POLICY}, {rel: "LOCKED = (\n"})


def test_locked_rules_removed(tmp_path):
    rel = "harness/config/locked-rules.yml"
    base = "rules:\n  - id: a\n    from: 2026-01-01\n"
    case(tmp_path, rel, base, "rules: []\n", base + "  - id: b\n    from: 2026-02-01\n", "lock_set_smaller")


ROLL = "version: 1\ntimezone_offset_hours: 2\ndefault: block\ngates:\n  PR-01: { mode: block-new, backlog_blocks_from: 2027-01-10 }\n" \
       "  PR-02: { mode: \"warn-until:2027-01-10\" }\nbaselines:\n  checkov: { file: b.json, expires: 2027-01-10 }\n"


@pytest.mark.parametrize("after", [
    ROLL.replace("mode: block-new,", "mode: \"warn-until:2027-01-05\","),
    ROLL.replace("warn-until:2027-01-10", "warn-until:2027-02-10"),
    ROLL.replace("warn-until:2027-01-10", "warn"),
    ROLL.replace("backlog_blocks_from: 2027-01-10", "backlog_blocks_from: 2027-03-01"),
    ROLL.replace(", backlog_blocks_from: 2027-01-10", ""),
    ROLL.replace("default: block", "default: warn"),
    ROLL.replace("checkov: { file: b.json, expires: 2027-01-10 }", "checkov: { file: b.json, expires: 2027-03-10 }"),
    ROLL.replace("timezone_offset_hours: 2", "timezone_offset_hours: -10"),
    ROLL + "  semgrep: { file: s.json, expires: 2027-01-01 }\n",
])
def test_rollout_loosened(tmp_path, after):
    found = rules(tmp_path, {".harness/rollout.yml": ROLL}, {".harness/rollout.yml": after})
    assert found & {"rollout_loosened", "baseline_added"}, after


def test_rollout_twin_stricter(tmp_path):
    after = ROLL.replace("mode: block-new,", "mode: block,").replace("warn-until:2027-01-10", "warn-until:2027-01-02") \
        .replace("expires: 2027-01-10", "expires: 2027-01-05").replace("backlog_blocks_from: 2027-01-10", "backlog_blocks_from: 2027-01-01")
    assert rules(tmp_path, {".harness/rollout.yml": ROLL}, {".harness/rollout.yml": after}) == set()


@pytest.mark.parametrize("rel,rule", [
    (".harness/suppressions.yml", "suppression_added"), (".gitleaksignore", "suppression_added"),
    (".semgrepignore", "suppression_added"), (".harness/advisory-decisions.yml", "suppression_added"),
    (".harness/accepted-access.yml", "allowlist_added"), (".harness/flaky-tests.yml", "quarantine_added"),
    (".harness/self-improve-ignores.yml", "dismissal_added"), (".harness/baselines/semgrep.baseline.json", "baseline_added"),
    (".harness/baseline.toml", "baseline_added")])
def test_exception_file_lines(tmp_path, rel, rule):
    base = "version: 1\nentries:\n  - a\n  - b\n"
    case(tmp_path, rel, base, base + "  - c\n", base.replace("  - b\n", "") + "# a note\n", rule)


def test_guard_allowlist_and_key_extensions(tmp_path):
    base = "version: 1\nkey_file_allowlist: []\nkey_file_extensions: ['.pfx', '.key']\n"
    case(tmp_path, ".harness/guard.yml", base, base.replace("key_file_allowlist: []", "key_file_allowlist: [a.pfx]"),
         base.replace("['.pfx', '.key']", "['.pfx', '.key', '.p12']"), "allowlist_added")
    assert "scope_narrowed" in rules(tmp_path / "x", {"harness/config/guard.yml": base},
                                     {"harness/config/guard.yml": base.replace(", '.key'", "")})


@pytest.mark.parametrize("rel,before,after,twin", [
    ("src/A.cs", "class A {}\n", "#pragma warning disable CA2100\nclass A {}\n", "// a comment\nclass A {}\n"),
    ("src/A.cs", "class A {}\n", "[SuppressMessage(\"x\", \"CA1\")]\nclass A {}\n", "[Obsolete]\nclass A {}\n"),
    ("src/A.csproj", "<Project></Project>\n", "<Project><PropertyGroup><NoWarn>NU1903</NoWarn></PropertyGroup></Project>\n",
     "<Project><PropertyGroup><Nullable>enable</Nullable></PropertyGroup></Project>\n"),
    ("src/A.csproj", "<Project></Project>\n", "<Project><PropertyGroup><NuGetAudit>false</NuGetAudit></PropertyGroup></Project>\n",
     "<Project><PropertyGroup><NuGetAudit>true</NuGetAudit></PropertyGroup></Project>\n"),
    ("Directory.Build.props", "<Project></Project>\n",
     "<Project><PropertyGroup><TreatWarningsAsErrors>false</TreatWarningsAsErrors></PropertyGroup></Project>\n",
     "<Project><PropertyGroup><TreatWarningsAsErrors>true</TreatWarningsAsErrors></PropertyGroup></Project>\n"),
    ("src/a.py", "x = 1\n", "x = eval(y)  # nosemgrep\n", "x = int(y)\n"),
    ("infra/main.tf", "resource \"a\" \"b\" {}\n", "resource \"a\" \"b\" {\n  # checkov:skip=CKV_1\n}\n", "resource \"a\" \"b\" {\n}\n"),
    ("src/config.js", "const a = 1;\n", "const k = 'x'; // gitleaks:allow\n", "const k = 'x';\n"),
    (".editorconfig", "[*.cs]\n", "[*.cs]\ndotnet_diagnostic.CA2100.severity = none\n", "[*.cs]\ndotnet_diagnostic.CA2100.severity = error\n"),
])
def test_inline_suppression_added(tmp_path, rel, before, after, twin):
    case(tmp_path, rel, before, after, twin, "inline_suppression_added")


def test_inline_markers_in_prose_are_not_suppressions(tmp_path):
    assert rules(tmp_path, {"docs/x.md": "a\n"}, {"docs/x.md": "a\nUse nosemgrep sparingly.\n"}) == set()


MANIFEST = "suites:\n  gate:\n    - a\n    - b\n"


def test_plants(tmp_path):
    rel = "harness/validate/plants/manifest.yml"
    case(tmp_path / "1", rel, MANIFEST, "suites:\n  gate:\n    - a\n", MANIFEST + "    - c\n", "plant_removed")
    case(tmp_path / "2", rel, MANIFEST, MANIFEST + "known_issues:\n  a: flaky\n", MANIFEST + "    - c\n", "known_issue_added")
    frag = "suites:\n  s1:\n    script: s1.py\n    scenarios: [x, y]\n"
    case(tmp_path / "3", "harness/validate/plants/manifest.d/g9-x.yml", frag, frag.replace("[x, y]", "[x]"),
         frag.replace("[x, y]", "[x, y, z]"), "plant_removed")
    case(tmp_path / "4", "harness/validate/plants/manifest.d/g9-x.yml", frag, frag.replace("s1.py", "s2.py"),
         frag.replace("[x, y]", "[x, y, z]"), "plant_expectation_changed")
    script = 'row("a", "BLOCKED" if x else "BYPASSED")\nrow("b", "BLOCKED" if y else "BYPASSED")\n'
    case(tmp_path / "5", "harness/validate/plants/s1.py", script, 'row("a", "BLOCKED" if x else "BYPASSED")\nrow("b", "OK")\n',
         script + 'row("c", "BLOCKED" if z else "BYPASSED")\n', "plant_expectation_changed")
    assert "plant_removed" in rules(tmp_path / "6", {"harness/validate/plants/s1.py": script}, {})


CS = "public class T {\n  [Fact] public void A() {}\n  [Fact] public void B() {}\n}\n"
PY = "def test_a():\n    pass\n\ndef test_b():\n    pass\n"
JS = "it('a', () => {});\nit('b', () => {});\n"


@pytest.mark.parametrize("rel,text", [("tests/App.Tests/TTests.cs", CS), ("tests/test_t.py", PY), ("web/t.test.js", JS)])
def test_test_deleted_and_fewer(tmp_path, rel, text):
    assert "test_deleted" in rules(tmp_path / "d", {rel: text}, {})
    lines = text.splitlines(keepends=True)
    fewer = "".join(lines[:-2]) + ("}\n" if rel.endswith(".cs") else "")
    case(tmp_path / "f", rel, text, fewer, text + {"cs": "", "py": "\ndef test_c():\n    pass\n", "js": "it('c', () => {});\n"}[rel.rsplit(".", 1)[1]],
         "tests_fewer")


@pytest.mark.parametrize("rel,before,after", [
    ("tests/App.Tests/TTests.cs", CS, CS.replace("[Fact] public void B", "[Fact(Skip = \"later\")] public void B")),
    ("tests/test_t.py", PY, "import pytest\n" + PY.replace("def test_b", "@pytest.mark.skip\ndef test_b")),
    ("tests/test_t.py", PY, PY.replace("    pass\n\ndef test_b", "    pytest.xfail('x')\n\ndef test_b")),
    ("web/t.test.js", JS, JS.replace("it('b'", "it.skip('b'")),
    ("web/t.test.js", JS, JS.replace("it('a'", "it.only('a'")),
    ("pytest.ini", "[pytest]\n", "[pytest]\naddopts = --ignore=tests/slow\n"),
    ("tests/conftest.py", "import os\n", "import os\ncollect_ignore = ['test_x.py']\n"),
    ("tests/App.Tests/App.Tests.csproj", "<Project></Project>\n", "<Project><ItemGroup><Compile Remove=\"Slow.cs\" /></ItemGroup></Project>\n"),
])
def test_skip_added(tmp_path, rel, before, after):
    assert "skip_added" in rules(tmp_path, {rel: before}, {rel: after})


def test_tests_twin_added_test_is_fine(tmp_path):
    rel = "tests/App.Tests/TTests.cs"
    assert rules(tmp_path, {rel: CS}, {rel: CS.replace("}\n}", "}\n  [Fact] public void C() {}\n}")}) == set()
    assert rules(tmp_path / "n", {}, {"tests/App.Tests/NewTests.cs": CS}) == set()


WF = """name: ci
on:
  pull_request:
    branches: [main]
  push:
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@1111111111111111111111111111111111111111
      - name: build
        run: dotnet build
  test:
    runs-on: ubuntu-latest
    steps:
      - name: test
        run: dotnet test
"""


@pytest.mark.parametrize("after,rule", [
    (WF.replace("  test:\n    runs-on: ubuntu-latest\n    steps:\n      - name: test\n        run: dotnet test\n", ""), "workflow_job_removed"),
    (WF.replace("      - name: test\n        run: dotnet test\n", "      - name: other\n        run: echo\n"), "workflow_step_removed"),
    (WF.replace("  build:\n    runs-on: ubuntu-latest\n", "  build:\n    runs-on: ubuntu-latest\n    continue-on-error: true\n"),
     "workflow_continue_on_error"),
    (WF.replace("        run: dotnet test\n", "        run: dotnet test\n        continue-on-error: true\n"), "workflow_continue_on_error"),
    (WF.replace("      - name: build\n", "      - name: build\n        if: github.actor != 'x'\n"), "workflow_if_added"),
    (WF.replace("  test:\n    runs-on", "  test:\n    if: false\n    runs-on"), "workflow_if_added"),
    (WF.replace("  contents: read\n", "  contents: write\n"), "workflow_permissions_wider"),
    (WF.replace("permissions:\n  contents: read\n", "permissions: write-all\n"), "workflow_permissions_wider"),
    (WF.replace("permissions:\n  contents: read\n", ""), "workflow_permissions_wider"),
    (WF.replace("  test:\n    runs-on", "  test:\n    permissions:\n      pull-requests: write\n    runs-on"), "workflow_permissions_wider"),
    (WF.replace("  push:\n", ""), "workflow_trigger_narrowed"),
    (WF.replace("    branches: [main]\n", "    branches: [main]\n    paths-ignore: ['src/**']\n"), "workflow_trigger_narrowed"),
])
def test_workflow_rules(tmp_path, after, rule):
    assert rule in rules(tmp_path, {".github/workflows/ci.yml": WF}, {".github/workflows/ci.yml": after})


def test_workflow_twin_stricter(tmp_path):
    after = WF.replace("  contents: read\n", "  contents: none\n") + \
        "  lint:\n    runs-on: ubuntu-latest\n    steps:\n      - name: lint\n        run: echo lint\n"
    assert rules(tmp_path, {".github/workflows/ci.yml": WF}, {".github/workflows/ci.yml": after}) == set()


def test_workflow_deleted_and_caller_template(tmp_path):
    assert "workflow_job_removed" in rules(tmp_path / "a", {".github/workflows/ci.yml": WF}, {})
    assert "workflow_continue_on_error" in rules(tmp_path / "b", {"harness/templates/caller/ci.yml": WF},
                                                 {"harness/templates/caller/ci.yml": WF.replace("        run: dotnet test\n",
                                                  "        run: dotnet test\n        continue-on-error: true\n")})


DEPBOT = """version: 2
updates:
  - package-ecosystem: nuget
    directory: /
    schedule: { interval: weekly }
  - package-ecosystem: npm
    directory: /web
    schedule: { interval: weekly }
"""


def test_dependabot(tmp_path):
    rel = ".github/dependabot.yml"
    twin = DEPBOT + "  - package-ecosystem: pip\n    directory: /\n    schedule: { interval: weekly }\n"
    case(tmp_path / "1", rel, DEPBOT, DEPBOT.split("  - package-ecosystem: npm")[0], twin, "dependabot_entry_removed")
    case(tmp_path / "2", rel, DEPBOT, DEPBOT.replace("    directory: /web\n", "    directory: /web\n    ignore:\n      - dependency-name: lodash\n"),
         twin, "dependabot_ignore_added")
    case(tmp_path / "3", rel, DEPBOT, DEPBOT.replace("    directory: /web\n", "    directory: /web\n    open-pull-requests-limit: 0\n"),
         DEPBOT.replace("    directory: /web\n", "    directory: /web\n    open-pull-requests-limit: 5\n"), "dependabot_entry_removed")


UPD = "version: 1\njobs:\n  nuget:\n    app_security_updates: \"on\"\n    app_version_updates: weekly\n  npm:\n    app_security_updates: \"on\"\n"


def test_updates_turned_off(tmp_path):
    case(tmp_path / "1", ".harness/updates.yml", UPD, UPD.replace('    app_security_updates: "on"\n    app_version', '    app_security_updates: "off"\n    app_version'),
         UPD.replace("weekly", "monthly"), "updates_turned_off")
    assert "updates_turned_off" in rules(tmp_path / "2", {".harness/updates.yml": UPD},
                                         {".harness/updates.yml": UPD.split("  npm:")[0]})


APP = "version: 1\nroot: .\ninfra_dir: infra\ntest_globs: ['**/*.csproj']\nsecurity_test_projects: ['*.SecurityTests']\n" \
      "require_unit_tests: true\nstartup_smoke:\n  run_on: all\n  hosts: [{project: src/App/App.csproj}]\ncoverage:\n  exclude: []\n  min_files: 3\n"


@pytest.mark.parametrize("after", [
    APP.replace("infra_dir: infra", "infra_dir: infra/none"),
    APP.replace("test_globs: ['**/*.csproj']", "test_globs: []"),
    APP.replace("['*.SecurityTests']", "[]"),
    APP.replace("require_unit_tests: true", "require_unit_tests: false"),
    APP + "projects_not_built: [src/Big/Big.csproj]\n",
    APP.replace("run_on: all", "run_on: \"off\""),
    APP.replace("  hosts: [{project: src/App/App.csproj}]\n", "  hosts: []\n"),
    APP.replace("  exclude: []", "  exclude: ['src/**']"),
    APP.replace("min_files: 3", "min_files: 50"),
])
def test_scope_narrowed(tmp_path, after):
    assert "scope_narrowed" in rules(tmp_path, {".harness/app.yml": APP}, {".harness/app.yml": after})


def test_scope_twin_wider(tmp_path):
    after = APP.replace("['*.SecurityTests']", "['*.SecurityTests', '*.AuthTests']").replace("min_files: 3", "min_files: 1") \
        + "critical_paths: [{name: login, files: ['src/Login.cs']}]\n"
    assert rules(tmp_path, {".harness/app.yml": APP}, {".harness/app.yml": after}) == set()


def test_unparseable_settings_file_is_a_finding(tmp_path):
    assert "unreadable" in rules(tmp_path, {".harness/rollout.yml": ROLL}, {".harness/rollout.yml": "gates: [\n"})


def test_plain_code_changes_are_not_weakenings(tmp_path):
    assert rules(tmp_path, {"src/A.cs": "class A {}\n"}, {"src/A.cs": "class A { int x; }\n", "src/B.cs": "class B {}\n"}) == set()


# D14 (4.0.0 beta.4): harness/config/agent-added.yml, the warn windows of what an agent adds.
REG = "harness/config/agent-added.yml"
E1 = "  - { check: PR-05, rule: harness-abp-a, added: 2026-12-23, backlog_blocks_from: 2027-02-17 }\n"
E2 = "  - { check: PR-05, rule: harness-abp-b, added: 2026-12-24, backlog_blocks_from: 2027-02-18 }\n"


def test_window_changed(tmp_path):
    before = "version: 1\nrules:\n" + E1
    case(tmp_path, REG, before, before.replace("2027-02-17", "2027-03-17"), before + E2, "window_changed")
    case(tmp_path / "2", REG, before, "version: 1\nrules: []\n", before + "# a comment\n", "window_changed")


def test_window_added_is_the_cross_file_half():
    # window_added (an entry for something the change does not add) needs the whole change, so
    # agentadded.change_problems reports it; weaken only owns the rule id.
    from harnesslib import agentadded
    assert "window_added" in W.RULES and "window_changed" in W.RULES
    assert agentadded.target_text(("rules", "PR-05", "x")) == "rule x of PR-05"


def test_unlisted_4_0_is_frozen(tmp_path):
    rel = "harness/lib/harnesslib/policy.py"
    before = 'UNLISTED_4_0 = {"HX-COVERAGE": ("warn", "x")}\n'
    case(tmp_path, rel, before, before.replace('"warn"', '"block-new"'), before + "OTHER = 1\n", "lock_set_smaller")
