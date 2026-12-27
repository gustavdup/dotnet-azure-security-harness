"""4.0.0-beta.7 PR C (the beta group, add-on): the agent route. An agent's new check is a beta check, new files
under harness/beta/ only (stage: beta, mode: full, no warn window); core fragments, the beta runner and the
graduation command are agent-locked; the weaken rules stage_lowered, warn_until_extended, full_to_light and
light_removed, each with a passing twin; beta_removed is a notice, never a weakening; the prompts name the beta
folder and carry no date."""
from __future__ import annotations

import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from harnesslib import agentpaths, policy
from harnesslib import botpr as B
from harnesslib import weaken as W

HARNESS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HARNESS / "validate" / "plants"))
import g1_botpr as G  # noqa: E402

TODAY = datetime.now(timezone.utc).date()
CHECKS = "harness/config/checks.yml"
CORE = "harness/config/checks.d/PR-77.yml"
BETA = "harness/beta/checks.d/B-ONE.yml"
BASE_CHECKS = """version: 1
workflows:
  pr-gate:
    checks:
      - { id: PR-01, owner: a, job: build }
      - { id: PR-02, owner: a, job: sast, mode: light }
"""


def write(root: Path, files: dict) -> None:
    for rel, text in files.items():
        if text is not None:
            (root / rel).parent.mkdir(parents=True, exist_ok=True)
            (root / rel).write_text(text)


def found(tmp_path: Path, base: dict, head: dict) -> list:
    b, h = tmp_path / "base", tmp_path / "head"
    write(b, base)
    write(h, head)
    out = W.detect(b, h, sorted(set(base) | set(head)))
    for w in out:
        assert w.rule in W.RULES, w
    return out


def rules(tmp_path, base, head) -> set:
    return {w.rule for w in found(tmp_path, base, head)}


def judge(tmp_path, base: dict, head: dict, category="new-gate", **kw):
    b, h = tmp_path / "base", tmp_path / "head"
    for root in (b, h):
        root.mkdir(parents=True, exist_ok=True)
    write(b, base)
    write(h, head)
    ch = sorted(rel for rel in set(base) | set(head) if base.get(rel) != head.get(rel))
    d = dict(repo="acme/app", pr_number=2, author_login="acme-harness[bot]", author_type="Bot",
             head_ref="harness-si/1-x", commit_authors=["acme-harness[bot]"], changed_files=ch, task_issue=1,
             category=category, go_ahead=True, started_by_policy=False)
    d.update(kw)
    return B.judge(B.PrFacts(**d), b, h, True)


def text(v) -> str:
    return " | ".join(v.details)


# ---------------------------------------------------------------- copies agree with policy.py


def test_the_copies_agree_with_policy():
    assert W.FRAGMENT_ID.pattern == policy.FRAGMENT_ID.pattern and W.FRAGMENT_ID_MAX == policy.FRAGMENT_ID_MAX
    assert W.RESERVED_IDS == policy.RESERVED_IDS
    assert W.CORE_FRAGMENT_DIR == f"harness/config/{policy.CORE_FRAGMENTS}/"
    assert policy.BETA_ROOTS == ("beta",) and W.BETA_FRAGMENT_DIR == f"harness/beta/{policy.BETA_FRAGMENTS}/"
    assert B.BETA_REFUSED_KEYS == policy.BETA_REFUSED_KEYS and B.BETA_RUNNERS == policy.BETA_RUNNERS


@pytest.mark.parametrize("cid,ok", [("B-ONE", True), ("PR-01-X", True), ("a" * 40, True), ("a" * 41, False),
                                    ("PR 99", False), ("PR--9", False), ("-PR", False), ("hx-policy", False),
                                    ("HX-RESULTS", False), (["X"], False), (7, False)])
def test_id_shape(cid, ok):
    assert (W.id_problem(cid) == "") is ok
    if isinstance(cid, str) and ok:
        assert policy.FRAGMENT_ID.match(cid)


# ---------------------------------------------------------------- the locks


@pytest.mark.parametrize("rel", ["harness/config/checks.d/PR-77.yml", "harness/config/checks.d/x/y.yml",
                                 "harness/lib/harnesslib/betarun.py", "harness/lib/harnesslib/graduate.py"])
def test_core_fragments_and_the_beta_code_are_agent_locked(rel):
    assert agentpaths.locked_by(rel)
    for cat in ("new-gate", "harness-fix"):
        assert not agentpaths.allowed(cat, rel, harness_repo=True, go_ahead=True, plan_paths=["harness/**"])


def test_the_beta_folder_is_open_to_a_new_gate_task():
    assert not agentpaths.locked_by(BETA)
    assert agentpaths.allowed("new-gate", BETA, harness_repo=True, go_ahead=True)
    assert not agentpaths.allowed("new-gate", BETA, harness_repo=False, go_ahead=True)


def test_rule_covers_stays_false_for_fragments():
    # Review of #371: INT-SETTINGS says "needs a person" for a changed file no rule reads. A new core fragment
    # is not a weakening, so a rule that read it would let an agent's core check pass there.
    assert not W.rule_covers(CORE) and not W.rule_covers(BETA)
    for name in ("checks.yml", "updates.yml", "app.yml", "rollout.yml"):   # review of #373, S1: not by base name
        assert not W.rule_covers(f"harness/config/checks.d/{name}") and not W.rule_covers(f"harness/beta/checks.d/{name}")
    assert W.rule_covers(CHECKS)


def test_int_settings_needs_a_person_for_any_core_fragment(tmp_path):
    from harnesslib.integrity import settings
    for name in ("checks.yml", "updates.yml", "app.yml", "PR-77.yml"):
        rel = f"harness/config/checks.d/{name}"
        b, h = tmp_path / name / "b", tmp_path / name / "h"
        write(b, {CHECKS: BASE_CHECKS})
        write(h, {CHECKS: BASE_CHECKS, rel: f"id: {name[:-4]}\nname: x\nowner: a\nworkflow: pr-gate\njob: x\n"})
        rows = [r for r in settings.evaluate(b, h, [rel], "agent", True) if rel in r["id"]]
        assert rows and rows[0]["status"] == "FAIL" and "needs a person" in rows[0]["detail"], (name, rows)


# ---------------------------------------------------------------- weaken: each rule and its twin


def test_stage_lowered(tmp_path):
    base = {CHECKS: BASE_CHECKS, BETA: None}
    moved = {CHECKS: BASE_CHECKS.replace("      - { id: PR-01, owner: a, job: build }\n", ""),
             "harness/beta/checks.d/PR-01.yml": G.beta_fragment("PR-01")}
    assert "stage_lowered" in rules(tmp_path / "w", dict(base, **{"harness/beta/checks.d/PR-01.yml": None}), moved)
    # twin: a new beta check with a new id lowers nothing
    assert rules(tmp_path / "t", base, {CHECKS: BASE_CHECKS, BETA: G.beta_fragment("B-ONE")}) == set()


def test_stage_lowered_from_a_core_fragment(tmp_path):
    core = "id: PR-77\nname: x\nowner: a\nworkflow: pr-gate\njob: build\n"
    got = rules(tmp_path, {CORE: core, "harness/beta/checks.d/PR-77.yml": None},
                {CORE: None, "harness/beta/checks.d/PR-77.yml": G.beta_fragment("PR-77")})
    assert "stage_lowered" in got and "registry_check_removed" not in got


@pytest.mark.parametrize("before,after,weaker", [
    ("job: build }", f"job: build, added: {TODAY}, warn_until: {TODAY + timedelta(days=30)} }}", True),   # added
    (f"job: build, added: {TODAY}, warn_until: {TODAY + timedelta(days=30)} }}",
     f"job: build, added: {TODAY}, warn_until: {TODAY + timedelta(days=31)} }}", True),                    # later
    (f"job: build, added: {TODAY}, warn_until: {TODAY + timedelta(days=30)} }}",
     f"job: build, added: {TODAY + timedelta(days=1)}, warn_until: {TODAY + timedelta(days=30)} }}", True),  # added later
    (f"job: build, added: {TODAY}, warn_until: {TODAY + timedelta(days=30)} }}",
     f"job: build, added: {TODAY}, warn_until: {TODAY + timedelta(days=29)} }}", False),                   # earlier
    (f"job: build, added: {TODAY}, warn_until: {TODAY + timedelta(days=30)} }}", "job: build }", False),   # removed
    (f"job: build, added: {TODAY}, warn_until: {TODAY + timedelta(days=30)} }}",
     f"job: build, added: {TODAY - timedelta(days=1)}, warn_until: {TODAY + timedelta(days=30)} }}", False),
    (f"job: build, added: {TODAY}, warn_until: {TODAY + timedelta(days=30)} }}",
     f"job: build, added: '{TODAY}', warn_until: '{TODAY + timedelta(days=30)}' }}", False),               # same day as text
])
def test_warn_until_extended(tmp_path, before, after, weaker):
    b = BASE_CHECKS.replace("job: build }", before)
    h = BASE_CHECKS.replace("job: build }", after)
    assert ("warn_until_extended" in rules(tmp_path, {CHECKS: b}, {CHECKS: h})) is weaker


def test_warn_until_extended_in_a_core_fragment(tmp_path):
    core = "id: PR-77\nname: x\nowner: a\nworkflow: pr-gate\njob: build\n"
    dated = core + f"added: {TODAY}\nwarn_until: {TODAY + timedelta(days=20)}\n"
    assert "warn_until_extended" in rules(tmp_path / "w", {CORE: core}, {CORE: dated})
    assert rules(tmp_path / "t", {CORE: dated}, {CORE: core}) == set()


@pytest.mark.parametrize("cid,after,rule", [
    ("PR-01", "job: build, mode: light }", "full_to_light"),
    ("PR-02", "job: sast, mode: full }", "light_removed"),
    ("PR-02", "job: sast }", "light_removed"),                   # no mode is full
])
def test_gate_mode_rules(tmp_path, cid, after, rule):
    old = "job: build }" if cid == "PR-01" else "job: sast, mode: light }"
    assert rule in rules(tmp_path, {CHECKS: BASE_CHECKS}, {CHECKS: BASE_CHECKS.replace(old, after)})


@pytest.mark.parametrize("old,new", [("job: build }", "job: build, mode: full }"),     # full stays full
                                     ("job: sast, mode: light }", "job: sast, mode: light, name: S }")])
def test_gate_mode_twins(tmp_path, old, new):
    assert rules(tmp_path, {CHECKS: BASE_CHECKS}, {CHECKS: BASE_CHECKS.replace(old, new)}) == set()


def test_a_core_fragment_removed_or_made_optional(tmp_path):
    core = "id: PR-77\nname: x\nowner: a\nworkflow: pr-gate\njob: build\n"
    assert "registry_check_removed" in rules(tmp_path / "r", {CORE: core}, {CORE: None})
    assert "registry_check_optional" in rules(tmp_path / "o", {CORE: core}, {CORE: core + "optional: true\n"})
    assert "registry_check_optional" in rules(tmp_path / "q", {CORE: core}, {CORE: core + "requires: central\n"})
    assert rules(tmp_path / "t", {CORE: core}, {CORE: core.replace("name: x", "name: y")}) == set()


def test_beta_removed_is_a_notice_never_a_weakening(tmp_path):
    base, head = {BETA: G.beta_fragment("B-ONE")}, {BETA: None}
    assert found(tmp_path / "d", base, head) == []
    b, h = tmp_path / "d" / "base", tmp_path / "d" / "head"
    assert [n.rule for n in W.notices(b, h, [BETA])] == ["beta_removed"]
    assert "beta_removed" not in W.RULES and W.NOTICE_RULES == ("beta_removed",)


def test_an_unreadable_fragment_is_unreadable(tmp_path):
    assert "unreadable" in rules(tmp_path, {CORE: "id: PR-77\n"}, {CORE: "id: [\n"})


def test_unlisted_knows_a_registry_date(tmp_path, monkeypatch):
    """Review of #371, S8: weaken._unlisted (locked) gives the mode Rollout.gate gives, a registry date included,
    after D14 and never for a check the lock table keeps blocking."""
    from harnesslib import agentadded, paths
    real = paths.central_config()
    cfg = tmp_path / "config"
    cfg.mkdir()
    (cfg / "agent-added.yml").write_text((real / "agent-added.yml").read_text())
    until = TODAY + timedelta(days=40)
    (cfg / "checks.yml").write_text(BASE_CHECKS.replace("PR-01, owner: a, job: build }",
                                                        f"XT-01, owner: a, job: build, added: {TODAY}, warn_until: {until} }}")
                                    + "      - { id: PR-04, owner: a, job: secrets }\n")
    (cfg / "checks.d").mkdir()
    (cfg / "checks.d" / "PR-77.yml").write_text(f"id: PR-77\nname: x\nowner: a\nworkflow: pr-gate\njob: x\n"
                                                f"added: {TODAY}\nwarn_until: {until}\n")
    monkeypatch.setattr(paths, "central_config", lambda: cfg)
    reg = policy.load_registry(cfg / "checks.yml", beta_roots=[])
    assert reg.warn_until() == {"XT-01": until, "PR-77": until}
    added = {e.check: e.backlog_blocks_from for e in agentadded.load_central().of("checks")}
    r = policy.Rollout(0.0, {}, policy.Gate("default", "block"), agent_added=added, registry_until=reg.warn_until())
    for cid in ("XT-01", "PR-77", "PR-02", "PR-04"):
        g = r.gate(cid)
        want = {"mode": f"warn-until:{g.until.isoformat()}" if g.kind == "warn-until" else g.kind}
        assert {k: v for k, v in W._unlisted(cid).items() if v is not None} == want, cid   # noqa: SLF001
    assert W._unlisted("XT-01") == {"mode": f"warn-until:{until.isoformat()}"}   # noqa: SLF001


def test_unlisted_never_dates_a_locked_check(tmp_path, monkeypatch):
    from harnesslib import paths
    real = paths.central_config()
    cfg = tmp_path / "config"
    cfg.mkdir()
    (cfg / "agent-added.yml").write_text((real / "agent-added.yml").read_text())
    locked = sorted(policy.LOCKED)[0]
    (cfg / "checks.yml").write_text(f"version: 1\nworkflows:\n  pr-gate:\n    checks:\n      - {{ id: {locked}, owner: a, "
                                    f"job: x, added: {TODAY}, warn_until: {TODAY + timedelta(days=5)} }}\n")
    monkeypatch.setattr(paths, "central_config", lambda: cfg)
    assert W._unlisted(locked) == {"mode": "block"}   # noqa: SLF001


# ---------------------------------------------------------------- HX-BOTPR: the beta route


CHECKOV = '''from checkov.common.models.enums import CheckResult, CheckCategories
from checkov.terraform.checks.resource.base_resource_check import BaseResourceCheck


class NewCheck(BaseResourceCheck):
    def __init__(self):
        super().__init__(name="x", id="HX_NEW", categories=[CheckCategories.GENERAL_SECURITY], supported_resources=["x"])

    def scan_resource_conf(self, conf):
        return CheckResult.PASSED


check = NewCheck()
'''


def test_a_clean_beta_check_passes_with_no_agent_added_entry(tmp_path):
    head = dict(G.BETA_CHECK, **{"harness/beta/checks.d/B-NEWCKV.yml": G.beta_fragment("B-NEWCKV", runner="checkov"),
                                 "harness/beta/rules/checkov/B-NEWCKV/new_check.py": CHECKOV,
                                 "harness/docs/BETA-NOTES.md": "notes\n"})
    v = judge(tmp_path, {CHECKS: BASE_CHECKS}, dict(head, **{CHECKS: BASE_CHECKS}))
    assert v.ok, v


@pytest.mark.parametrize("over,why", [
    (dict(stage="core"), "stage: beta"), (dict(stage=None), "stage: beta"),
    (dict(mode="light"), "mode: full"), (dict(mode=None), "mode: full"),
    (dict(warn_until=str(TODAY + timedelta(days=9))), "warn_until on a beta check"),
    (dict(job="build"), "job on a beta check"), (dict(requires="central"), "requires on a beta check"),
    (dict(runner="shell"), "runner is one of"),
    (dict(added=str(TODAY + timedelta(days=3))), "is in the future"), (dict(added=None), "added is the day"),
])
def test_a_beta_fragment_an_agent_may_not_write(tmp_path, over, why):
    v = judge(tmp_path, {}, {G.BETA_FRAG: G.beta_fragment(**over)})
    assert not v.ok and v.reason == "outside_category" and why in text(v), v


@pytest.mark.parametrize("rel,body,why", [
    ("harness/beta/checks.d/B-OTHER.yml", G.beta_fragment(), "named after its id"),
    ("harness/beta/checks.d/B 1.yml", G.beta_fragment("B 1"), "single hyphens"),
    ("harness/beta/checks.d/HX-POLICY.yml", G.beta_fragment("HX-POLICY"), "gate's own rows"),
    ("harness/beta/checks.d/sub/B-NEWCHECK.yml", G.beta_fragment(), "not a beta check file"),
    ("harness/beta/run.py", "X = 1\n", "not a beta check file"),
    ("harness/beta/lib/other/x.py", "X = 1\n", "not a beta check file"),
    ("harness/beta/rules/semgrep/x.json", "{}", "not a beta check file"),
    ("harness/beta/rules/semgrep/x.yml", "rules: []\n", "not a beta check file"),          # flat: no check folder
    ("harness/beta/rules/semgrep/B-X/x.yml", "rules: []\n", "belongs to a beta check this change adds"),
    ("harness/beta/lib/betachecks/b_x.py", "X = 1\n", "the module of a module check this change adds"),
    ("harness/beta/lib/betachecks/sub/b_x.py", "X = 1\n", "not a beta check file"),
    ("harness/beta/tests/B-X/test_x.py", "def test_x():\n    pass\n", "belongs to a beta check this change adds"),
    ("harness/Beta/checks.d/B-NEWCHECK.yml", G.beta_fragment(), "in lower case"),
    ("harness/beta/checks.d/B-NEWCHECK.yml", "- id: B-NEWCHECK\n", "one mapping"),
])
def test_a_beta_path_or_name_an_agent_may_not_add(tmp_path, rel, body, why):
    v = judge(tmp_path, {}, {rel: body})
    assert not v.ok and why in text(v), v


def test_a_beta_module_keeps_the_new_module_rules(tmp_path):
    frag = {G.BETA_FRAG: G.beta_fragment()}
    v = judge(tmp_path, {}, dict(frag, **{"harness/beta/lib/betachecks/b_newcheck.py": "import re\nre.compile = None\n"}))
    assert not v.ok and v.reason == "check_weakened", v
    ckv = {"harness/beta/checks.d/B-C.yml": G.beta_fragment("B-C", runner="checkov")}
    v = judge(tmp_path / "2", {}, dict(ckv, **{"harness/beta/rules/checkov/B-C/x.py": "import os\nos.system('x')\n"}))
    assert not v.ok and "Checkov" in text(v), v
    v = judge(tmp_path / "3", {}, {"harness/beta/lib/betachecks/__init__.py": ""})
    assert not v.ok and v.reason == "protected_path", v


@pytest.mark.parametrize("category,kw", [("new-gate", {}), ("harness-fix", {"allowed_paths": ["harness/beta/**"]})])
def test_an_agent_never_changes_or_removes_a_beta_file(tmp_path, category, kw):
    base = {G.BETA_FRAG: G.beta_fragment()}
    for i, head in enumerate(({G.BETA_FRAG: G.beta_fragment(name="Other")}, {G.BETA_FRAG: None})):
        v = judge(tmp_path / str(i), base, head, category=category, **kw)
        assert not v.ok and "existing beta file" in text(v), (category, v)


@pytest.mark.parametrize("rel,runner", [("harness/beta/rules/semgrep/B-NEWCHECK/r.yml", "module"),
                                        ("harness/beta/lib/betachecks/b_newcheck.py", "semgrep")])
def test_a_file_matches_its_checks_runner(tmp_path, rel, runner):
    v = judge(tmp_path, {}, {G.BETA_FRAG: G.beta_fragment(runner=runner), rel: "rules: []\n" if rel.endswith(".yml") else "X = 1\n"})
    assert not v.ok and v.reason == "outside_category", v


def test_no_new_file_for_an_existing_beta_check(tmp_path):
    """Review of #374: the beta run gives a check only its own files, so a file for an existing check is refused."""
    base = {G.BETA_FRAG: G.beta_fragment()}
    for i, rel in enumerate(("harness/beta/lib/betachecks/b_newcheck.py", "harness/beta/rules/semgrep/B-NEWCHECK/x.yml",
                             "harness/beta/plants/B-NEWCHECK/x.yml", "harness/beta/tests/B-NEWCHECK/test_x.py")):
        v = judge(tmp_path / str(i), base, dict(base, **{rel: "X = 1\n"}))
        assert not v.ok and "this change adds" in text(v), (rel, v)


def test_harness_fix_adding_a_bad_beta_fragment_is_refused_too(tmp_path):
    v = judge(tmp_path, {}, {G.BETA_FRAG: G.beta_fragment(stage="core")}, category="harness-fix",
              allowed_paths=["harness/beta/**"])
    assert not v.ok and "stage: beta" in text(v), v


@pytest.mark.parametrize("entry,why", [
    ("{ id: PR-99, owner: a, job: build, stage: core }", "never sets `stage`"),
    (f"{{ id: PR-99, owner: a, job: build, added: {TODAY}, warn_until: {TODAY + timedelta(days=5)} }}", "never sets `warn_until`"),
    ("{ id: PR-99, owner: a, job: build, mode: light }", "`mode: full`"),
    ("{ id: 'PR 99', owner: a, job: build }", "single hyphens"),
    ("{ id: hx-results, owner: a, job: build }", "gate's own rows"),
])
def test_an_agents_new_checks_yml_entry(entry, why):
    head = BASE_CHECKS + f"      - {entry}\n"
    probs = B.agent_entry_problems(CHECKS, BASE_CHECKS, head)
    assert probs and all(r == "outside_category" for r, _ in probs) and why in " ".join(d for _, d in probs), probs


def test_an_agents_new_checks_yml_entry_twins():
    ok = BASE_CHECKS + "      - { id: PR-99, owner: a, job: build, mode: full }\n"
    assert B.agent_entry_problems(CHECKS, BASE_CHECKS, ok) == []
    # an existing entry with a key is the extension point's and weaken's business, not this rule's
    assert B.agent_entry_problems(CHECKS, BASE_CHECKS, BASE_CHECKS) == []


def test_an_agent_never_graduates_a_beta_check(tmp_path):
    tree = tmp_path / "tree"
    write(tree, {G.BETA_FRAG: G.beta_fragment()})
    head = BASE_CHECKS + "      - { id: b-newcheck, owner: a, job: build }\n"
    probs = B.agent_entry_problems(CHECKS, BASE_CHECKS, head, [tree])
    assert any("a person graduates" in d for _, d in probs), probs
    # Where the beta folder cannot be read, the registry loader's duplicate id refusal stops the change.
    assert B.agent_entry_problems(CHECKS, BASE_CHECKS, head, []) == []


def test_the_beta_id_refusal_reads_the_head_checkout(tmp_path):
    """Review of #373, S2: HX-BOTPR's base root holds only the changed files; the head checkout is read too."""
    base = {CHECKS: BASE_CHECKS, G.REGISTRY: None}
    head = {CHECKS: BASE_CHECKS + "      - { id: B-ONE, owner: a, job: build }\n", G.REGISTRY: G.registry(checks=["B-ONE"])}
    b, h = tmp_path / "base", tmp_path / "head"
    write(b, base)
    write(h, dict(head, **{BETA: G.beta_fragment("B-ONE")}))     # the beta file is unchanged: only in the checkout
    d = dict(repo="acme/app", pr_number=2, author_login="acme-harness[bot]", author_type="Bot", head_ref="harness-si/1-x",
             commit_authors=["acme-harness[bot]"], changed_files=sorted(head), task_issue=1, category="new-gate",
             go_ahead=True, started_by_policy=False)
    v = B.judge(B.PrFacts(**d), b, h, True)
    assert not v.ok and "a beta check of that id exists" in text(v), v


def test_added_is_not_before_the_pull_request(tmp_path):
    """Review of #373, S4: a beta check's age counts from `added`, so it is never before the day before the pull
    request was opened (HX-BOTPR); the push guard has no creation date and checks only the upper bound."""
    created = TODAY - timedelta(days=3)
    old = G.beta_fragment(added=str(created - timedelta(days=2)))
    probs = B.beta_path_problems(G.BETA_FRAG, None, old, created=created)
    assert any("before this pull request was opened" in d for _, d in probs), probs
    assert B.beta_path_problems(G.BETA_FRAG, None, G.beta_fragment(added=str(created - timedelta(days=1))), created=created) == []
    assert B.beta_path_problems(G.BETA_FRAG, None, old) == []
    v = judge(tmp_path, {}, {G.BETA_FRAG: old}, created_at=f"{created.isoformat()}T10:00:00Z")
    assert not v.ok and "before this pull request was opened" in text(v), v


def test_the_d14_route_still_works(tmp_path):
    """PR D retires agent-added.yml; until then an agent's checks.yml entry still needs its window."""
    base = {CHECKS: BASE_CHECKS}
    head = {CHECKS: BASE_CHECKS + "      - { id: PR-99, owner: a, job: build }\n"}
    v = judge(tmp_path / "no", base, head)
    assert not v.ok and "agent-added.yml" in text(v), v
    v = judge(tmp_path / "ok", base, dict(head, **{G.REGISTRY: G.registry(checks=["PR-99"])}))
    assert v.ok, v


# ---------------------------------------------------------------- the prompts


def test_the_prompts_send_new_checks_to_the_beta_folder():
    from harnesslib.selfimprove import roles
    f = {"repo": "acme/harness", "target_repo": "acme/harness", "category": "new-gate", "risk": "high",
         "allowed_paths": "harness/beta/**", "attempt": "1", "beta_rules": roles.beta_rules(["harness/beta/**"])}
    for role in ("plan", "code", "review"):
        t = " ".join(roles.instructions(role, f).split())
        assert "harness/beta/" in t and "stage: beta" in t and "mode: full" in t, role
        assert "$" not in t and not re.search(r"\d{4}-\d{2}-\d{2}", t), role
    code = " ".join(roles.instructions("code", f).split())
    for k in policy.BETA_REFUSED_KEYS:
        assert f"`{k}`" in code, k
    for r in policy.BETA_RUNNERS:
        assert f"`{r}`" in code, r
    assert "harness/config/checks.d/" in code and "a person does that when graduating a check" in code


def test_the_standing_texts_send_new_checks_to_the_beta_folder():
    """Review of #373, B2: the agent instructions template and the task issue's acceptance lines name harness/beta/,
    and name agent-added.yml only for a code scanning job."""
    from harnesslib.selfimprove import issues
    tpl = (HARNESS / "templates" / "agents" / "self-improve-agent.md").read_text()
    texts = {"template": tpl, "new-gate": issues.ACCEPTANCE_BY_CATEGORY["new-gate"],
             "harness-fix": issues.ACCEPTANCE_BY_CATEGORY["harness-fix"]}
    for name, t in texts.items():
        flat = " ".join(t.split())
        assert name == "harness-fix" or "harness/beta/" in flat, name
        for sentence in re.split(r"(?<=[.;])\s", flat):
            if "agent-added.yml" in sentence:
                assert "code scanning job" in sentence, (name, sentence)
    assert "harness/beta/" in issues.ACCEPTANCE_BY_CATEGORY["harness-fix"]
    for f in ("AGENTS.md", "CLAUDE.md"):
        assert "a new check or rule is a beta check" in " ".join((HARNESS.parent / f).read_text().split()), f


def test_the_roles_carry_no_window_dates():
    from harnesslib.selfimprove import roles
    facts = roles.facts(None, {"repo": "acme/harness", "category": "new-gate"})
    assert "window_added" not in facts and "window_date" not in facts and "beta_rules" in facts


def test_push_guard_lets_a_later_attempt_add_to_its_own_beta_check(tmp_path):
    """Recheck of #373, R1: a later attempt's patch has no fragment (an earlier attempt added it)."""
    earlier = {G.BETA_FRAG: G.beta_fragment(), "harness/beta/lib/betachecks/b_newcheck.py": "def main(argv=None):\n    return 0\n"}
    later = {"harness/beta/tests/B-NEWCHECK/test_newcheck.py": "def test_main():\n    assert True\n"}
    for name, task_added, ok in (("own", tuple(earlier), True), ("not-own", (), False)):
        repo = tmp_path / name / "repo"
        G.make_repo(repo, dict(G.HX_BASE, **earlier), dict(G.HX_BASE, **earlier, **later))
        patch = tmp_path / name / "p.patch"
        patch.write_text(G.git(repo, "diff", "--binary", "HEAD~1", "HEAD") + "\n")
        G.git(repo, "reset", "-q", "--hard", "HEAD~1")
        v = B.guard_patch(repo, patch, "new-gate", harness_repo=True, go_ahead=True, task_added=task_added)
        assert v.ok is ok, (name, v)
        if not ok:
            assert "this change adds" in " ".join(v.details), v
