"""4.0.0-beta.7 PR D (plan J4, J9, MF6; review of #374, S6): python -m harnesslib.graduate, a person's command that
moves a beta check into core in one step. Every check, rule and file here is made up for the test."""
from __future__ import annotations

import shutil
from datetime import date, timedelta
from pathlib import Path

import pytest
import yaml

from harnesslib import graduate as G
from harnesslib import policy as P

HARNESS = Path(__file__).resolve().parents[1]
TODAY = date(2027, 1, 4)
ADDED = date(2026, 12, 28)
SG_RULE = ("rules:\n  - id: {rid}\n    pattern: made_up_call()\n    message: m\n    languages: [csharp]\n"
           "    severity: ERROR\n")
CK_CHECK = ('from checkov.arm.base_resource_check import BaseResourceCheck\n\n\nclass C(BaseResourceCheck):\n'
            '    def __init__(self) -> None:\n        super().__init__(name="n", id="{rid}", categories=(), '
            'supported_resources=("Microsoft.KeyVault/vaults",))\n\n\ncheck = C()\n')


@pytest.fixture
def home(tmp_path):
    """A harness folder: the shipped config and core rules, a harnesslib with one module, no beta checks yet."""
    h = tmp_path / "harness"
    shutil.copytree(HARNESS / "config", h / "config")
    shutil.copytree(HARNESS / "github", h / "github")
    (h / "lib" / "harnesslib").mkdir(parents=True)
    (h / "lib" / "harnesslib" / "scanners.py").write_text("X = 1\n")
    return h


def beta(home: Path, cid: str, runner: str, *, rules: dict | None = None, attack=True, control=True,
         added: date = ADDED, tests=True) -> None:
    b = home / "beta"
    (b / "checks.d").mkdir(parents=True, exist_ok=True)
    (b / "checks.d" / f"{cid}.yml").write_text(yaml.safe_dump(
        {"id": cid, "name": "Made up beta check", "owner": "[Security owner]", "stage": "beta", "mode": "full",
         "added": added.isoformat(), "issue": 400, "runner": runner, "title": "Made up beta check",
         "protects": "An example", "tool": "harness", "group": "Code"}, sort_keys=False))
    idl = cid.lower().replace("-", "_")
    if runner == "module":
        (b / "lib" / "betachecks").mkdir(parents=True, exist_ok=True)
        (b / "lib" / "betachecks" / f"{idl}.py").write_text("def main(argv=None):\n    return 0\n")
    for name, text in (rules or {}).items():
        d = b / "rules" / runner / cid
        d.mkdir(parents=True, exist_ok=True)
        (d / name).write_text(text)
    if attack:
        (b / "plants" / cid / "attack").mkdir(parents=True, exist_ok=True)
        (b / "plants" / cid / "attack" / "Bad.cs").write_text("class Bad { void M() { made_up_call(); } }\n")
    if control:
        (b / "plants" / cid / "control").mkdir(parents=True, exist_ok=True)
        (b / "plants" / cid / "control" / "Good.cs").write_text("class Good { void M() { } }\n")
    if tests:
        (b / "tests" / cid / "data").mkdir(parents=True, exist_ok=True)
        (b / "tests" / cid / "test_made_up.py").write_text("def test_it():\n    assert True\n")
        (b / "tests" / cid / "data" / "x.json").write_text("{}\n")


def refused(home, cid, text, **kw):
    with pytest.raises(G.GraduateError, match=text):
        G.plan(home, cid, today=TODAY, **kw)


# ---------------------------------------------------------------- module checks


def test_a_module_check_graduates_planned_with_the_default_date(home):
    beta(home, "B-MADE-UP", "module")
    pl = G.plan(home, "B-MADE-UP", today=TODAY)
    assert pl.warn_until == ADDED + timedelta(days=56)
    G.apply(home, pl)
    assert not (home / "beta" / "checks.d" / "B-MADE-UP.yml").exists()
    assert (home / "lib" / "harnesslib" / "b_made_up.py").is_file()
    assert (home / "validate" / "plants" / "graduated" / "B-MADE-UP" / "attack" / "Bad.cs").is_file()
    assert (home / "validate" / "plants" / "graduated" / "B-MADE-UP" / "control" / "Good.cs").is_file()
    assert (home / "tests" / "test_graduated_b_made_up_made_up.py").is_file()
    assert (home / "tests" / "fixtures" / "graduated" / "b_made_up" / "data" / "x.json").is_file()
    assert not (home / "beta" / "plants" / "B-MADE-UP").exists() and not (home / "beta" / "tests" / "B-MADE-UP").exists()
    reg = P.load_registry(home / "config" / "checks.yml")
    c = next(c for c in reg.workflows["pr-gate"] if c.id == "B-MADE-UP")
    assert (c.stage, c.mode, c.planned, c.warn_until, c.added, c.issue) == ("core", "full", True, ADDED + timedelta(days=56),
                                                                           ADDED, 400)
    assert "B-MADE-UP" not in reg.beta and reg.warn_until()["B-MADE-UP"] == ADDED + timedelta(days=56)
    assert "B-MADE-UP" not in {x.id for x in reg.expected("pr-gate", "pull_request", {"central": True})}   # planned


def test_a_second_run_changes_nothing(home):
    beta(home, "B-MADE-UP", "module")
    G.apply(home, G.plan(home, "B-MADE-UP", today=TODAY))
    before = sorted(p.relative_to(home).as_posix() for p in home.rglob("*"))
    pl = G.plan(home, "B-MADE-UP", today=TODAY)
    assert pl.done and "already graduated" in G.report(home, pl, False)
    G.apply(home, pl)
    assert sorted(p.relative_to(home).as_posix() for p in home.rglob("*")) == before
    assert G.main(["B-MADE-UP", "--home", str(home), "--today", TODAY.isoformat()]) == 0


def test_the_dry_run_changes_nothing_and_lists_the_trusted_paths(home, capsys):
    beta(home, "B-MADE-UP", "module")
    before = sorted(p.relative_to(home).as_posix() for p in home.rglob("*"))
    assert G.main(["B-MADE-UP", "--home", str(home), "--today", TODAY.isoformat(), "--dry-run"]) == 0
    out = capsys.readouterr().out
    assert sorted(p.relative_to(home).as_posix() for p in home.rglob("*")) == before
    assert out.startswith("Would graduate B-MADE-UP (runner module); warn_until: 2027-02-22")
    for p in ("harness/lib/harnesslib/b_made_up.py", "harness/config/checks.d/B-MADE-UP.yml",
              "harness/validate/plants/graduated/B-MADE-UP/attack/Bad.cs", "harness/tests/test_graduated_b_made_up_made_up.py"):
        assert f"- `{p}`" in out, p
    assert "harness-integrity-change" in out and "remove `planned: true`" in out


def test_a_harnesslib_name_clash_is_refused(home):
    beta(home, "scanners", "module")
    refused(home, "scanners", "harnesslib already has a module named scanners")


def test_a_module_graduation_does_not_break_the_verdict(home, tmp_path):
    """planned: true keeps an unwired check out of the expected rows (plan J9), so the verdict has no missing row."""
    from harnesslib import aggregate as A
    from test_400_b7d_retire import PR_IDS
    from harnesslib import result as R
    from datetime import datetime, timezone
    beta(home, "B-MADE-UP", "module")
    G.apply(home, G.plan(home, "B-MADE-UP", today=TODAY))
    for cid in PR_IDS:
        R.finish(tmp_path / "res", cid, "PASS", "ok", 1, 1)
    root = home.parent
    for b in ((yaml.safe_load((home / "config" / "rollout.yml").read_text()) or {}).get("baselines") or {}).values():
        (root / b["file"]).parent.mkdir(parents=True, exist_ok=True)
        (root / b["file"]).write_text("{}")
    v = A.aggregate(tmp_path / "res", home / "config", "pr-gate", "pull_request", {},
                    now=datetime(2027, 1, 5, 10, tzinfo=timezone.utc), repo_root=root)
    assert not any(r.check_id == "B-MADE-UP" for r in v.rows)
    assert v.overall != "CONFIG_ERROR", v.errors


# ---------------------------------------------------------------- rule checks


def test_a_semgrep_check_graduates_with_a_rule_window(home):
    beta(home, "B-RULE", "semgrep", rules={"r.yml": SG_RULE.format(rid="harness-made-up-sql")})
    G.apply(home, G.plan(home, "B-RULE", today=TODAY))
    assert (home / "github/pr-gate/PR-02-semgrep/rules/b_rule_r.yml").is_file()
    w = P.load_rule_windows(home / "config", TODAY)
    assert [(x.id, x.check, x.rules, x.warn_until) for x in w.windows] == [
        ("B-RULE", "PR-02-HX", ("harness-made-up-sql",), ADDED + timedelta(days=56))]
    assert not (home / "config" / "checks.d" / "B-RULE.yml").exists()     # a rule check adds no check
    assert "B-RULE" not in P.load_registry(home / "config" / "checks.yml").beta


def test_an_abp_rule_joins_pr05_and_a_checkov_check_pr07(home):
    beta(home, "B-ABP", "semgrep", rules={"r.yml": SG_RULE.format(rid="harness-abp-made-up")})
    G.apply(home, G.plan(home, "B-ABP", today=TODAY))
    assert (home / "github/pr-gate/PR-05-abp-guard/rules/b_abp_r.yml").is_file()
    beta(home, "B-CK", "checkov", rules={"MadeUp.py": CK_CHECK.format(rid="HX_MADE_UP_VAULT")})
    G.apply(home, G.plan(home, "B-CK", today=TODAY, warn_until="2027-02-01"))
    assert (home / "github/pr-gate/PR-07-checkov/custom-checks/b_ck_MadeUp.py").is_file()
    w = {x.id: x for x in P.load_rule_windows(home / "config").windows}
    assert w["B-ABP"].check == "PR-05" and w["B-CK"].check == "PR-07" and w["B-CK"].warn_until == date(2027, 2, 1)


@pytest.mark.parametrize("rules, text", [
    ({"r.yml": SG_RULE.format(rid="made-up-sql")}, "harness-<name>"),
    ({"r.yml": SG_RULE.format(rid="harness-x.y")}, "harness-<name>"),
    ({"r.yml": SG_RULE.format(rid="harness-x") + SG_RULE.format(rid="harness-x").split("rules:\n", 1)[1]}, "written twice"),
    ({"r.yml": SG_RULE.format(rid="harness-abp-appservice-method-without-authorization")}, "already used by a core rule"),
    ({"r.yml": SG_RULE.format(rid="harness-abp-a"), "s.yml": SG_RULE.format(rid="harness-b")}, "more than one check"),
    ({"r.yml": "rules: []\n"}, "no rule ids read"),
    ({"r.txt": "x"}, "not a Semgrep rule file"),
])
def test_bad_semgrep_rules_are_refused(home, rules, text):
    beta(home, "B-RULE", "semgrep", rules=rules)
    refused(home, "B-RULE", text)


@pytest.mark.parametrize("rid, text", [("CKV_AZURE_1", "HX_<NAME>"), ("HX_AZURE_1", "already used by a core rule")])
def test_bad_checkov_ids_are_refused(home, rid, text):
    beta(home, "B-CK", "checkov", rules={"MadeUp.py": CK_CHECK.format(rid=rid)})
    refused(home, "B-CK", text)


def test_a_rule_another_graduated_check_owns_is_refused(home):
    beta(home, "B-ONE", "semgrep", rules={"r.yml": SG_RULE.format(rid="harness-made-up-one")})
    G.apply(home, G.plan(home, "B-ONE", today=TODAY))
    (home / "github/pr-gate/PR-02-semgrep/rules/b_one_r.yml").unlink()     # only the window holds the id now
    beta(home, "B-TWO", "semgrep", rules={"r.yml": SG_RULE.format(rid="harness-made-up-one")})
    refused(home, "B-TWO", "already used")


def test_the_taken_ids_include_the_locked_rules(home):
    """A locked rule is a registry pack id (never harness-*, so the shape rule keeps them apart); it is read too."""
    taken = G.core_rule_ids(home)
    assert "csharp-sqli" in taken["locked"] and "HX_AZURE_1" in taken["checkov"]
    assert "harness-abp-appservice-method-without-authorization" in taken["semgrep"]


# ---------------------------------------------------------------- refusals for any check


@pytest.mark.parametrize("attack, control, text", [(False, True, "has no attack plant:"),
                                                   (True, False, "has no control plant:"),
                                                   (False, False, "has no attack plant and no control plant")])
def test_no_plants_is_refused(home, attack, control, text):
    beta(home, "B-MADE-UP", "module", attack=attack, control=control)
    refused(home, "B-MADE-UP", text)


def test_a_link_in_the_plants_is_refused(home):
    beta(home, "B-MADE-UP", "module")
    (home / "beta" / "plants" / "B-MADE-UP" / "attack" / "ln.cs").symlink_to(home / "config" / "checks.yml")
    refused(home, "B-MADE-UP", "is a link")


def test_an_existing_target_is_refused(home):
    beta(home, "B-MADE-UP", "module")
    (home / "tests").mkdir()
    (home / "tests" / "test_graduated_b_made_up_made_up.py").write_text("X = 1\n")
    refused(home, "B-MADE-UP", "exists already")


def test_the_team_root_and_an_unknown_id_are_refused(home):
    beta(home, "B-MADE-UP", "module")
    refused(home, "B-MADE-UP", "overlay", root="team")
    refused(home, "B-NONE", "no beta check B-NONE")
    assert G.main(["B-MADE-UP", "--home", str(home), "--root", "team"]) == 2
    assert (home / "beta" / "checks.d" / "B-MADE-UP.yml").exists()


def test_a_stray_file_of_the_check_is_refused(home):
    beta(home, "B-MADE-UP", "module")
    (home / "beta" / "extra" / "B-MADE-UP").mkdir(parents=True)
    (home / "beta" / "extra" / "B-MADE-UP" / "x.txt").write_text("x")
    refused(home, "B-MADE-UP", "outside the layout")


# ---------------------------------------------------------------- the date


def test_the_default_date_and_its_caps():
    assert G.default_warn_until(ADDED, TODAY) == ADDED + timedelta(days=56)
    assert G.default_warn_until(ADDED, ADDED + timedelta(days=56)) is None      # the day has come: no window
    assert G.default_warn_until(ADDED, ADDED + timedelta(days=70)) is None


@pytest.mark.parametrize("asked, text", [("2027-01-04", "not ahead of today"), ("2027-03-29", "past the cap"),
                                         ("soon", "YYYY-MM-DD or none")])
def test_a_persons_date_is_capped(home, asked, text):
    beta(home, "B-MADE-UP", "module")
    refused(home, "B-MADE-UP", text, warn_until=asked)


def test_a_persons_none_and_a_late_graduation_have_no_window(home):
    beta(home, "B-MADE-UP", "module")
    pl = G.plan(home, "B-MADE-UP", today=TODAY, warn_until="none")
    assert pl.warn_until is None and any("no warn_until" in n for n in pl.notes)
    assert "warn_until" not in pl.writes[home / "config" / "checks.d" / "B-MADE-UP.yml"].split("\n", 2)[2]
    late = G.plan(home, "B-MADE-UP", today=ADDED + timedelta(days=60))
    assert late.warn_until is None


# ---------------------------------------------------------------- review of #376 (S3, S4, N1 to N3)


def _tree(home):
    return sorted(p.relative_to(home).as_posix() for p in home.rglob("*"))


def test_a_file_in_place_of_a_target_folder_is_refused_and_nothing_moves(home):
    beta(home, "B-MADE-UP", "module")
    (home / "tests").mkdir()
    (home / "tests" / "fixtures").write_text("a file, not a folder\n")
    before = _tree(home)
    refused(home, "B-MADE-UP", "is a link or a file")
    assert _tree(home) == before


def test_a_failed_move_is_undone(home, monkeypatch):
    beta(home, "B-MADE-UP", "module")
    pl = G.plan(home, "B-MADE-UP", today=TODAY)
    before = _tree(home)
    real, calls = shutil.move, []

    def flaky(s, t):
        calls.append(t)
        if len(calls) == 3:
            raise PermissionError("made up")
        return real(s, t)
    monkeypatch.setattr(G.shutil, "move", flaky)
    with pytest.raises(G.GraduateError, match="every move was undone"):
        G.apply(home, pl)
    monkeypatch.setattr(G.shutil, "move", real)
    after = _tree(home)
    assert set(before) <= set(after)          # every beta file is back; only empty target folders may be left
    assert all((home / p).is_dir() for p in set(after) - set(before))
    assert (home / "beta" / "checks.d" / "B-MADE-UP.yml").is_file()


@pytest.mark.parametrize("name", ["Bad\x1b[2K.cs", "Bad`x`.cs", "@someone.cs", "Bad\t.cs", "Bad\u202e.cs"])
def test_a_name_that_is_not_plain_is_refused(home, name):
    beta(home, "B-MADE-UP", "module")
    (home / "beta" / "plants" / "B-MADE-UP" / "attack" / name).write_text("x\n")
    before = _tree(home)
    refused(home, "B-MADE-UP", "not plain")
    assert _tree(home) == before


@pytest.mark.parametrize("text", [
    # a decoy id beside the real one passed by name
    CK_CHECK.replace("class C", 'id = "HX_DECOY"\nREAL = "CKV_AZURE_1"\n\n\nclass C').replace('id="{rid}"', "id=REAL"),
    # the id as a positional argument
    CK_CHECK.replace('super().__init__(name="n", id="{rid}", ', 'super().__init__("n", "CKV_AZURE_1", '),
    # the id through **
    CK_CHECK.replace('super().__init__(name="n", id="{rid}", ', 'super().__init__(**{{"id": "CKV_AZURE_1"}}, name="n", '),
    # single quotes: the PR-07 canary would not read it
    CK_CHECK.replace('id="{rid}"', "id='{rid}'"),
])
def test_a_checkov_id_is_read_as_checkov_registers_it(home, text):
    beta(home, "B-CK", "checkov", rules={"MadeUp.py": text.format(rid="HX_MADE_UP_VAULT")})
    with pytest.raises(G.GraduateError):
        G.plan(home, "B-CK", today=TODAY)


def test_a_checkov_graduation_says_to_extend_the_canary(home):
    beta(home, "B-CK", "checkov", rules={"MadeUp.py": CK_CHECK.format(rid="HX_MADE_UP_VAULT")})
    pl = G.plan(home, "B-CK", today=TODAY)
    assert any("canary" in n and "HX_MADE_UP_VAULT" in n for n in pl.notes)


def test_an_id_that_is_a_path_a_future_added_and_a_stdlib_name_are_refused(home):
    (home / "config" / "checks.d").mkdir(exist_ok=True)
    refused(home, "../checks", "is not a check id")
    beta(home, "B-LATER", "module", added=TODAY + timedelta(days=5))
    refused(home, "B-LATER", "in the future")
    beta(home, "json", "module")
    refused(home, "json", "standard library")
