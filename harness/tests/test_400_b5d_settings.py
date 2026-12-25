"""4.0.0-beta.5 PR D: INT-SETTINGS (settings no weaker than base), INT-BASETESTS (base tests kept by
agent pull requests, static) and the weaken rules ruleset_floor_lowered and codeowners_weaker. Each
weakening has a passing twin."""
from __future__ import annotations

from pathlib import Path

import pytest

from harnesslib import weaken as W
from harnesslib.integrity import basetests as BT
from harnesslib.integrity import settings as ST


def put(root: Path, files: dict) -> None:
    for rel, text in files.items():
        if text is None:
            continue
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text)


def trees(tmp_path: Path, base: dict, head: dict) -> tuple:
    b, h = tmp_path / "base", tmp_path / "head"
    put(b, base)
    put(h, head)
    return b, h, sorted(r for r in set(base) | set(head) if base.get(r) != head.get(r))


def rules(tmp_path: Path, base: dict, head: dict) -> set:
    b, h, changed = trees(tmp_path, base, head)
    found = W.detect(b, h, changed)
    for f in found:
        assert f.rule in W.RULES, f
    return {f.rule for f in found}


# ---------------------------------------------------------------- ruleset_floor_lowered

BT_TOML = """schema_version = 1
config_path_in_repo = ".harness/baseline.toml"

[branch_ruleset]
required_approvals = 1
require_code_owner_review = true
required_status_checks = ["Final verdict", "Integrity verdict"]

[tag_ruleset]
admin_bypass = false

[codeowners]
owners = ["@alice", "@bob"]

[code_owners]
owners = ["alice", "bob"]
"""
REL_BT = ".harness/baseline.toml"


@pytest.mark.parametrize("weaker,stricter", [
    # fewer required status checks
    (BT_TOML.replace('"Final verdict", "Integrity verdict"', '"Final verdict"'),
     BT_TOML.replace('"Final verdict", "Integrity verdict"', '"Final verdict", "Integrity verdict", "X"')),
    # fewer approvals
    (BT_TOML.replace("required_approvals = 1", "required_approvals = 0"),
     BT_TOML.replace("required_approvals = 1", "required_approvals = 2")),
    # code-owner review off
    (BT_TOML.replace("require_code_owner_review = true", "require_code_owner_review = false"),
     BT_TOML.replace("require_code_owner_review = true", "require_code_owner_review = true  # kept")),
    # a bypass added: an admin bypass turned on
    (BT_TOML.replace("admin_bypass = false", "admin_bypass = true"),
     BT_TOML.replace("admin_bypass = false", "admin_bypass = false  # kept")),
    # a bypass added: a bypass actor list gains an entry
    (BT_TOML.replace("required_approvals = 1", 'required_approvals = 1\nbypass_actors = ["admin"]'),
     BT_TOML.replace("required_approvals = 1", "required_approvals = 1\nbypass_actors = []")),
    # a bypass added: the single-owner fallback switched to the owner bypass
    (BT_TOML.replace('owners = ["alice", "bob"]', 'owners = ["alice", "bob"]\nsingle_owner_fallback = "owner_bypass_review_ruleset"'),
     BT_TOML.replace('owners = ["alice", "bob"]', 'owners = ["alice", "bob"]\nsingle_owner_fallback = "second_reviewer:carol"')),
    # fewer recorded code owners ([code_owners], E's key, and repo-baseline's [codeowners], read together)
    (BT_TOML.replace('owners = ["alice", "bob"]', 'owners = ["alice"]').replace('owners = ["@alice", "@bob"]', 'owners = ["@alice"]'),
     BT_TOML.replace('owners = ["alice", "bob"]', 'owners = ["alice", "bob", "carol"]')),
    # a swapped owner is a removal; case and @ are ignored
    (BT_TOML.replace('"bob"', '"mallory"').replace('"@bob"', '"@mallory"'),
     BT_TOML.replace('owners = ["@alice", "@bob"]', 'owners = ["@ALICE", "bob", "@carol"]')),
])
def test_ruleset_floor_lowered_each_field(tmp_path, weaker, stricter):
    assert "ruleset_floor_lowered" in rules(tmp_path / "w", {REL_BT: BT_TOML}, {REL_BT: weaker})
    # baseline_added (any added line in baseline.toml) may fire on the twin; the floor rule does not
    assert "ruleset_floor_lowered" not in rules(tmp_path / "t", {REL_BT: BT_TOML}, {REL_BT: stricter})


def test_ruleset_floor_key_dropped_and_file_deleted(tmp_path):
    dropped = BT_TOML.replace("required_approvals = 1\n", "")
    assert "ruleset_floor_lowered" in rules(tmp_path / "a", {REL_BT: BT_TOML}, {REL_BT: dropped})
    assert "ruleset_floor_lowered" in rules(tmp_path / "b", {REL_BT: BT_TOML}, {REL_BT: None})
    assert "unreadable" in rules(tmp_path / "c", {REL_BT: BT_TOML}, {REL_BT: "[branch_ruleset\n"})


def test_ruleset_floor_owner_tables_compared_each_on_its_own(tmp_path):
    """Review of #329, M9: [code_owners] (the integrity block) and [codeowners] (the protected paths) have
    different roles; an owner gone from one is a finding even when the other still names them."""
    head = BT_TOML.replace('[codeowners]\nowners = ["@alice", "@bob"]\n', "[codeowners]\n")
    assert "ruleset_floor_lowered" in rules(tmp_path / "a", {REL_BT: BT_TOML}, {REL_BT: head})
    head = BT_TOML.replace('owners = ["alice", "bob"]', 'owners = ["alice"]')
    assert "ruleset_floor_lowered" in rules(tmp_path / "b", {REL_BT: BT_TOML}, {REL_BT: head})


def test_ruleset_floor_owners_absent_on_both_sides_is_no_finding(tmp_path):
    base = "[branch_ruleset]\nrequired_approvals = 1\n"
    head = "[branch_ruleset]\nrequired_approvals = 1\nrequire_code_owner_review = true\n"
    assert "ruleset_floor_lowered" not in rules(tmp_path, {REL_BT: base}, {REL_BT: head})


# ---------------------------------------------------------------- codeowners_weaker

CO = """# owners
/.github/            @alice @bob  # TEST REPO
/.harness/           @alice
/harness/config/     @alice
"""


@pytest.mark.parametrize("rel", [".github/CODEOWNERS", "CODEOWNERS", "docs/CODEOWNERS"])
@pytest.mark.parametrize("weaker", [
    CO.replace("/.harness/           @alice\n", ""),                              # a removed line
    CO.replace("@alice @bob", "@alice"),                                          # a removed owner
    CO.replace("/harness/config/ ", "/harness/config/integrity.yml"),             # a narrowed pattern
    CO + "/harness/config/integrity.yml\n",                                       # a line with no owner added
    CO + "/.github/ @alice\n",                                                    # written again, last line wins
])
def test_codeowners_weaker(tmp_path, rel, weaker):
    assert "codeowners_weaker" in rules(tmp_path, {rel: CO}, {rel: weaker})


def test_codeowners_twin_added_owner_and_new_line(tmp_path):
    head = CO.replace("/.harness/           @alice", "/.harness/           @alice @carol") \
        + "/harness/config/integrity.yml   @alice @bob\n"
    assert rules(tmp_path, {".github/CODEOWNERS": CO}, {".github/CODEOWNERS": head}) == set()


def test_codeowners_deleted_and_shadowed(tmp_path):
    assert "codeowners_weaker" in rules(tmp_path / "d", {".github/CODEOWNERS": CO}, {".github/CODEOWNERS": None})
    # a new .github/CODEOWNERS replaces the root one GitHub read before: judged against it
    b, h = tmp_path / "s" / "base", tmp_path / "s" / "head"
    put(b, {"CODEOWNERS": CO})
    put(h, {"CODEOWNERS": CO, ".github/CODEOWNERS": "/.github/ @alice\n"})
    found = W.detect(b, h, [".github/CODEOWNERS"])
    assert any(f.rule == "codeowners_weaker" and "replaces CODEOWNERS" in f.detail for f in found), found
    put(h, {".github/CODEOWNERS": CO + "/docs/ @alice @bob\n"})
    assert not [f for f in W.detect(b, h, [".github/CODEOWNERS"]) if f.rule == "codeowners_weaker"]


def test_codeowners_comments():
    lines = W.codeowners_lines("# c\n/a/ @X @y # note\n\\#odd @z\n/b/\n")
    assert lines == {"/a/": {"@x", "@y"}, "\\#odd": {"@z"}, "/b/": set()}


# ---------------------------------------------------------------- rule_covers

@pytest.mark.parametrize("rel", [
    ".harness/suppressions.yml", ".harness/rollout.yml", ".harness/app.yml", ".harness/accepted-access.yml",
    ".harness/baseline.toml", ".harness/guard.yml", "harness/config/checks.yml", "harness/config/updates.yml",
    "harness/config/agent-added.yml", ".github/CODEOWNERS", "CODEOWNERS", "docs/CODEOWNERS",
    ".github/workflows/pr-gate.yml", ".github/dependabot.yml", "harness/config/gitleaks.toml", ".gitleaksignore",
    "harness/lib/harnesslib/policy.py", "harness/validate/plants/manifest.yml"])
def test_rule_covers_structural_files(rel):
    assert W.rule_covers(rel)


@pytest.mark.parametrize("rel", [".harness/estate.yml", ".harness/self-improve.yml", ".harness/stack-manifest.yml",
                                 "harness/config/alert-routes.yml", "harness/config/x.py", "../x", ""])
def test_rule_covers_not_the_catch_all_rules(rel):
    assert not W.rule_covers(rel)


# ---------------------------------------------------------------- INT-SETTINGS

CALLER = """name: pr gate
on: pull_request
jobs:
  integrity:
    uses: acme/harness/.github/workflows/addon-integrity.yml@0123456789012345678901234567890123456789 # v4.0.0
    with:
      settings-dir: {dir}
"""
ROLL = "version: 1\ndefault: block\ngates:\n  PR-04:\n    mode: block\n"
SUPP = "version: 1\nsuppressions:\n  - id: a\n"


def statuses(rows) -> list:
    return [r["status"] for r in rows]


def settings(tmp_path, base, head, cls, central=False):
    b, h, changed = trees(tmp_path, base, head)
    return ST.evaluate(b, h, changed, cls, central)


@pytest.mark.parametrize("rel,before,weaker,twin", [
    (".harness/suppressions.yml", SUPP, SUPP + "  - id: b\n", SUPP.replace("  - id: a\n", "")),
    (".harness/rollout.yml", ROLL, ROLL.replace("mode: block\n", "mode: warn\n"), ROLL + "  PR-05:\n    mode: block\n"),
    (".harness/baseline.toml", BT_TOML, BT_TOML.replace("required_approvals = 1", "required_approvals = 0"),
     BT_TOML.replace("[tag_ruleset]\n", "[tag_ruleset]\n# a note\n")),
    (".github/CODEOWNERS", CO, CO.replace("@alice @bob", "@alice"), CO.replace("@alice @bob", "@alice @bob @carol")),
])
def test_settings_each_kind_agent_fails_twin_passes(tmp_path, rel, before, weaker, twin):
    rows = settings(tmp_path / "w", {rel: before}, {rel: weaker}, "agent")
    assert statuses(rows) == ["FAIL"] and rows[0]["items"], rows
    rows = settings(tmp_path / "t", {rel: before}, {rel: twin}, "agent")
    assert statuses(rows) == ["PASS"], rows


def test_settings_person_warns_and_uncovered_file_is_a_notice(tmp_path):
    rows = settings(tmp_path / "a", {".harness/suppressions.yml": SUPP}, {".harness/suppressions.yml": SUPP + "  - id: b\n"}, "person")
    assert statuses(rows) == ["WARN"] and "code-owner review" in rows[0]["detail"]
    rows = settings(tmp_path / "b", {".harness/estate.yml": "a: 1\n"}, {".harness/estate.yml": "a: 2\n"}, "person")
    assert statuses(rows) == ["PASS"] and rows[0]["detail"].startswith("notice: needs a person")
    rows = settings(tmp_path / "c", {".harness/estate.yml": "a: 1\n"}, {".harness/estate.yml": "a: 2\n"}, "agent")
    assert statuses(rows) == ["FAIL"] and "needs a person" in rows[0]["detail"]


def test_settings_dependabot_never_changes_settings(tmp_path):
    rows = settings(tmp_path, {".harness/rollout.yml": ROLL}, {".harness/rollout.yml": ROLL + "  PR-05:\n    mode: block\n"},
                    "dependabot")
    assert statuses(rows) == ["FAIL"] and "Dependabot never changes settings" in rows[0]["detail"]


def test_settings_folder_comes_from_the_base_caller(tmp_path):
    wf = ".github/workflows/pr-gate.yml"
    base = {wf: CALLER.format(dir="config/harness"), "config/harness/suppressions.yml": SUPP, ".harness/suppressions.yml": SUPP}
    # the head points its caller at .harness and weakens config/harness: the base's folder is still judged
    head = {wf: CALLER.format(dir=".harness"), "config/harness/suppressions.yml": SUPP + "  - id: b\n",
            ".harness/suppressions.yml": SUPP + "  - id: b\n"}
    rows = settings(tmp_path, base, head, "agent")
    by = {r["id"]: r["status"] for r in rows}
    assert by["INT-SETTINGS: config/harness/suppressions.yml"] == "FAIL"
    assert "INT-SETTINGS: .harness/suppressions.yml" not in by      # not the base's folder
    assert ST.caller_dirs(tmp_path / "base") == ["config/harness"]
    assert ST.caller_dirs(tmp_path / "head") == [".harness"]


GATE_CALL = """name: pr gate
on: pull_request
jobs:
  harness:
    uses: acme/harness/.github/workflows/pr-gate.yml@0123456789012345678901234567890123456789 # v4.0.0
    with:
      settings-dir: ops/harness
"""


def test_settings_folder_of_the_base_gate_call_counts_too(tmp_path):
    wf = ".github/workflows/pr-gate.yml"
    base = {wf: GATE_CALL, "ops/harness/suppressions.yml": SUPP}
    head = {wf: GATE_CALL, "ops/harness/suppressions.yml": SUPP + "  - id: b\n"}
    rows = settings(tmp_path, base, head, "agent")
    assert [(r["id"], r["status"]) for r in rows] == [("INT-SETTINGS: ops/harness/suppressions.yml", "FAIL")]


def test_settings_default_folder_and_bad_base_caller(tmp_path):
    rows = settings(tmp_path / "a", {"src/a.cs": "x"}, {"src/a.cs": "y"}, "agent")
    assert statuses(rows) == ["PASS"] and ".harness/" in rows[0]["detail"]
    wf = ".github/workflows/pr-gate.yml"
    rows = settings(tmp_path / "b", {wf: CALLER.format(dir="../outside")}, {wf: CALLER.format(dir="../outside")}, "agent")
    assert statuses(rows) == ["ERROR"]
    rows = settings(tmp_path / "c", {wf: "jobs: [\n"}, {wf: "jobs: [\n"}, "agent")
    assert statuses(rows) == ["ERROR"]


def test_settings_baseline_where_config_path_points(tmp_path):
    cfg = BT_TOML.replace('config_path_in_repo = ".harness/baseline.toml"', 'config_path_in_repo = "ops/baseline.toml"')
    base = {".harness/baseline.toml": cfg, "ops/baseline.toml": BT_TOML}
    head = {".harness/baseline.toml": cfg, "ops/baseline.toml": BT_TOML.replace("required_approvals = 1", "required_approvals = 0")}
    rows = settings(tmp_path, base, head, "agent")
    assert [r["id"] for r in rows] == ["INT-SETTINGS: ops/baseline.toml"] and statuses(rows) == ["FAIL"]


def test_settings_harness_repo_reads_harness_config(tmp_path):
    rel = "harness/config/rollout.yml"
    weaker = ROLL.replace("mode: block\n", "mode: warn\n")
    assert statuses(settings(tmp_path / "c", {rel: ROLL}, {rel: weaker}, "agent", central=True)) == ["FAIL"]
    # a product repo has no harness/config settings folder
    assert statuses(settings(tmp_path / "p", {rel: ROLL}, {rel: weaker}, "agent", central=False)) == ["PASS"]


# ---------------------------------------------------------------- INT-BASETESTS

PY = "def test_a():\n    assert 1\n\n\ndef test_b():\n    assert 1\n"
CS = "using Xunit;\npublic class AuthTests\n{\n    [Fact] public void LoginRequired() { }\n    [Fact] public void Other() { }\n}\n"
PROJ = '<Project Sdk="Microsoft.NET.Sdk">\n  <PropertyGroup>\n    <TargetFramework>net10.0</TargetFramework>\n  </PropertyGroup>\n</Project>\n'
TP, TC, TJ = "tests/test_x.py", "tests/App.Tests/AuthTests.cs", "tests/App.Tests/App.Tests.csproj"


def basetests(tmp_path, base, head, cls, base_tests=None):
    b, h, changed = trees(tmp_path, base, head)
    return BT.evaluate(b, h, changed, cls, base_tests)


@pytest.mark.parametrize("rel,before,after,rule", [
    (TP, PY, None, "test_deleted"),
    (TP, PY, PY.split("\n\n\n")[0] + "\n", "tests_fewer"),
    (TP, PY, "import pytest\n\n\n" "@pytest.mark.skip\n" + PY, "skip_added"),
    (TC, CS, "using Fact = System.ObsoleteAttribute;\n" + CS.replace("using Xunit;\n", ""), "test_alias_added"),
    (TC, CS, "#define NEVER\n" + CS, "conditional_added"),
    (TC, CS, CS.replace("[Fact] public void LoginRequired", "[Fake.Fact] public void LoginRequired"), "test_attribute_changed"),
    (TJ, PROJ, PROJ.replace("</PropertyGroup>", "  <DefineConstants>NEVER</DefineConstants>\n  </PropertyGroup>"),
     "test_build_changed"),
])
def test_basetests_each_rule_fails_an_agent_pr(tmp_path, rel, before, after, rule):
    rows = basetests(tmp_path, {rel: before}, {rel: after}, "agent")
    assert statuses(rows) == ["FAIL"] and any(i.startswith(rule) for i in rows[0]["items"]), rows


def test_basetests_agent_new_test_passes(tmp_path):
    rows = basetests(tmp_path, {TP: PY}, {TP: PY + "\n\ndef test_c():\n    assert 1\n"}, "agent")
    assert statuses(rows) == ["PASS"]


@pytest.mark.parametrize("cls", ["person", "dependabot"])
def test_basetests_not_binding_for_people_and_dependabot(tmp_path, cls):
    rows = basetests(tmp_path, {TP: PY}, {TP: None}, cls)
    assert statuses(rows) == ["PASS"] and "not binding" in rows[0]["detail"]


def test_basetests_other_rules_do_not_count(tmp_path):
    # a suppression is INT-SETTINGS' business, not this check's
    rows = basetests(tmp_path, {".harness/suppressions.yml": SUPP}, {".harness/suppressions.yml": SUPP + "  - id: b\n"}, "agent")
    assert statuses(rows) == ["PASS"]


def test_basetests_base_list_from_source(tmp_path):
    base_tests = {"harness/tests": ["test_x.py::test_a", "test_x.py::test_b[1]", "test_x.py::test_b[2]"]}
    ok = basetests(tmp_path / "ok", {"harness/tests/test_x.py": PY}, {"harness/tests/test_x.py": PY}, "agent", base_tests)
    assert statuses(ok) == ["PASS"] and "base-test list" in ok[0]["detail"]
    # the list names a file the change did not touch, now holding fewer tests (only the list can see it)
    b, h = tmp_path / "gone" / "base", tmp_path / "gone" / "head"
    put(b, {"harness/tests/test_x.py": PY})
    put(h, {"harness/tests/test_x.py": PY.split("\n\n\n")[0] + "\n"})
    rows = BT.evaluate(b, h, [], "agent", base_tests)
    assert statuses(rows) == ["FAIL"] and rows[0]["items"] == ["harness/tests/test_x.py: 2 -> 1 tests"]


# ---------------------------------------------------------------- the module contract and A's runner

class _Ctx:
    def __init__(self, base, head, changed, cls, central=False):
        self.base_tree, self.head_tree, self.changed, self.cls, self.central = base, head, changed, cls, central


def test_run_returns_rows(tmp_path):
    b, h, changed = trees(tmp_path, {TP: PY, ".harness/rollout.yml": ROLL},
                          {TP: None, ".harness/rollout.yml": ROLL.replace("mode: block\n", "mode: warn\n")})
    rows = ST.run(_Ctx(b, h, changed, "agent"))
    assert [(r.id, r.status) for r in rows] == [("INT-SETTINGS: .harness/rollout.yml", "FAIL")]
    rows = BT.run(_Ctx(b, h, changed, "agent"))
    assert [(r.id, r.status) for r in rows] == [("INT-BASETESTS", "FAIL")]


def _dependabot_gh():
    from test_400_b5a_fakes import FakeGh, commit, commits_route
    gh = FakeGh()
    commits_route(gh, [commit(author="dependabot[bot]", committer="dependabot[bot]", verified=True)])
    return gh


def _build(tmp_path, base, head, ev, gh):
    from test_400_b5a_fakes import merge_repo
    from harnesslib.integrity import config, light
    repo = merge_repo(tmp_path / "r", base, head)
    return light.build(repo, ev, central=False, settings_dir=".harness", cfg=config.load(), gh=gh, work=tmp_path / "w")


def test_runner_keeps_a_dependabot_settings_change_failed(tmp_path):
    """Through A's light.build (classify, export, binds): a Dependabot change to .harness/rollout.yml that
    weakens nothing is still FAIL, and binds never lowers it."""
    from test_400_b5a_fakes import event
    base = {".harness/rollout.yml": ROLL, "README.md": "x\n"}
    head = {".harness/rollout.yml": ROLL + "  PR-05:\n    mode: block\n"}
    res = _build(tmp_path, base, head, event(author="dependabot[bot]", atype="Bot", head_ref="dependabot/x"), _dependabot_gh())
    assert res.cls == "dependabot", res.notes
    by = {r.id: r for r in res.rows}
    row = by["INT-SETTINGS: .harness/rollout.yml"]
    assert row.status == "FAIL" and "Dependabot never changes settings" in row.detail
    assert by["INT-BASETESTS"].status == "PASS" and res.result == "fail"


def test_runner_person_warn_stays_warn(tmp_path):
    from test_400_b5a_fakes import FakeGh, commit, commits_route, event
    gh = FakeGh()
    commits_route(gh, [commit()])
    base = {".harness/suppressions.yml": SUPP}
    res = _build(tmp_path, base, {".harness/suppressions.yml": SUPP + "  - id: b\n"}, event(), gh)
    assert res.cls == "person"
    assert {r.id: r.status for r in res.rows}["INT-SETTINGS: .harness/suppressions.yml"] == "WARN"


# ---------------------------------------------------------------- weaken copies and condition = "AND"

def test_weaken_copies_agree_with_their_sources():
    from harnesslib import agentadded, app
    assert W.APP_SCOPE_DEFAULTS == {k: app.DEFAULTS[k] for k in W.APP_SCOPE_DEFAULTS}
    assert W.AGENT_ADDED_FILE == agentadded.FILE_REL and W.AGENT_ADDED_SECTIONS == agentadded.SECTIONS
    text = "checks:\n  - {check: HX-A, added: 2026-12-01}\nrules: []\n"
    assert W._registry_entries_json(text) == agentadded.registry_entries_json(text)


GL = """[[rules]]
id = "generic-api-key"
regex = "key=([a-z0-9]{32})"

[[rules.allowlists]]
condition = "AND"
paths = ["fixtures/"]
regexes = ["key=test"]
"""


def test_gitleaks_condition_and_removed(tmp_path):
    rel = "harness/config/gitleaks.toml"
    assert "allowlist_added" in rules(tmp_path / "a", {rel: GL}, {rel: GL.replace('condition = "AND"\n', "")})
    assert "allowlist_added" in rules(tmp_path / "b", {rel: GL}, {rel: GL.replace('"AND"', '"OR"')})
    twin = GL + '\n[[rules]]\nid = "another-key"\nregex = "tok=([a-z0-9]{40})"\n'      # AND kept, a rule added
    assert rules(tmp_path / "t", {rel: GL}, {rel: twin}) == set()


def test_new_rule_ids_are_listed():
    assert "ruleset_floor_lowered" in W.RULES and "codeowners_weaker" in W.RULES
    assert set(BT.TEST_RULES) <= set(W.RULES)
