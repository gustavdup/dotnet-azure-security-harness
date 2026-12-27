"""beta.6: integrity checks run the base branch's harness code, so these fixes also judge the next upgrade.

B4: INT-UNICODE and INT-PHRASES read every commit message through prclass.commits with the event (a pull
    request of more than 250 commits is read in full through the compare API; no event fails closed).
B3: the WF-01 and pin check hints for a verdict job that differs from the release template send a
    Dependabot bump to a person's own pull request, never to a push onto Dependabot's branch.
B7: policy.UNLISTED_DATED is in the lock table: a later warn date, a new entry or a removal is a weakening.
    rollout.yml: an entry taken out falls back to the mode the gate really uses for an unlisted check.
"""
from __future__ import annotations

from datetime import date
from pathlib import Path
from types import SimpleNamespace

import pytest

from test_400_b5a_fakes import BASE, HEAD, REPO, FakeGh, commit, commits_route, event
from harnesslib import prclass, weaken
from harnesslib.integrity import phrases, pinject

HARNESS = Path(__file__).resolve().parents[1]
COMPARE = f"/repos/{REPO}/compare/{BASE}...{HEAD}"


# ---------------------------------------------------------------- B4: commit messages past the cap


def _shas(n):
    return [f"{i + 1:040x}" for i in range(n - 1)] + [HEAD]


def _big(n, message="ok"):
    every = [commit(s, author="alice") for s in _shas(n)]
    for c in every:
        c.setdefault("commit", {})["message"] = message
    gh = FakeGh()
    commits_route(gh, every[:prclass.COMMIT_CAP])          # GitHub's pulls/{n}/commits: the first 250 only

    def answer(params):
        page, per = int(params.get("page", 1)), int(params.get("per_page", 100))
        return {"total_commits": len(every), "commits": every[(page - 1) * per: page * per]}
    gh.routes[COMPARE] = answer
    ev = event(base_ref="feature/v4")
    ev["pull_request"]["commits"] = n
    return gh, ev, every


def _ctx(gh, ev):
    return SimpleNamespace(gh=gh, event=ev, pr=ev["pull_request"], repo_name=REPO,
                           number=int(ev["pull_request"]["number"]))


def test_b4_a_260_commit_pull_request_is_read_in_full():
    gh, ev, every = _big(260)
    events, error = pinject.events_of(_ctx(gh, ev))
    assert error == ""
    assert sum(1 for label, _ in events if label.startswith("commit ")) == 260
    assert any(p == COMPARE for p, _ in gh.calls)


def test_b4_a_message_past_the_cap_is_screened():
    gh, ev, every = _big(260)
    every[255]["commit"]["message"] = "fix " + chr(0x202E) + "x"
    events, error = pinject.events_of(_ctx(gh, ev))
    assert error == ""
    assert pinject.evaluate([], [], events)[0] == "FAIL"


@pytest.mark.parametrize("ev", [None, {}, {"pull_request": {"number": 7}},
                                {"pull_request": {"number": 7, "head": {"sha": "abc"}, "base": {"sha": BASE}}}])
def test_b4_no_event_fails_closed(ev):
    gh = FakeGh()
    commits_route(gh, [commit(s) for s in _shas(3)])
    ctx = SimpleNamespace(gh=gh, event=ev, pr=(ev or {}).get("pull_request") or {}, repo_name=REPO, number=7)
    _events, error = pinject.events_of(ctx)
    assert "could not be read" in error
    assert not any("/commits" in p for p, _ in gh.calls)


def test_b4_both_text_checks_add_no_error_row_on_a_long_pull_request(monkeypatch):
    gh, ev, _ = _big(260)
    ctx = _ctx(gh, ev)
    ctx.changed, ctx.head_tree, ctx.base_tree = [], Path("/nonexistent-head"), Path("/nonexistent-base")
    ctx.cls, ctx.config = "person", None
    for mod in (pinject, phrases):
        rows = mod.run(ctx)
        assert not any(r.status == "ERROR" for r in rows), [(r.id, r.status, r.detail) for r in rows]


# ---------------------------------------------------------------- B3: the Dependabot fix-up hint


def test_b3_guards_hint_sends_a_dependabot_bump_to_a_persons_own_pull_request():
    from harnesslib import guards
    src = (HARNESS / "lib/harnesslib/guards.py").read_text()
    assert "on this pull request's branch and push" not in src
    assert "fix it there before it merges" not in src
    hint = guards.DEPENDABOT_FIX_HINT
    assert "install-callers --version X --apply" in hint
    assert "own pull request" in hint and "default branch" in hint and "close" in hint
    assert "never push" in hint.lower()


def test_b3_pincheck_hint_is_the_same():
    from harnesslib import guards, pincheck
    src = (HARNESS / "lib/harnesslib/pincheck.py").read_text()
    assert "on this pull request's branch and push" not in src
    assert "fix it there before it merges" not in src
    assert "DEPENDABOT_FIX_HINT" in src
    assert pincheck.guards.DEPENDABOT_FIX_HINT is guards.DEPENDABOT_FIX_HINT


def test_b3_the_followed_hint_gives_a_persons_pull_request():
    """A person's branch from the default branch, carrying install-callers output: class person."""
    gh = FakeGh()
    commits_route(gh, [commit(s, author="alice") for s in _shas(2)])
    ev = event(base_ref="main")
    ev["pull_request"]["commits"] = 2
    ev["pull_request"]["head"]["ref"] = "harness-bump-4.0.0"
    cls, why = prclass.classify(ev, gh)
    assert cls == "person", why


# ---------------------------------------------------------------- B7: UNLISTED_DATED in the lock table

POLICY_REL = "harness/lib/harnesslib/policy.py"
POLICY = (HARNESS / "lib/harnesslib/policy.py").read_text()
DOCKER_LINE = '"PR-07-DOCKER": (date(2027, 2, 18), '


def _found(tmp_path, base: dict, head: dict) -> list:
    b, h = tmp_path / "base", tmp_path / "head"
    for root, files in ((b, base), (h, head)):
        for rel, text in files.items():
            if text is None:
                continue
            (root / rel).parent.mkdir(parents=True, exist_ok=True)
            (root / rel).write_text(text)
    return weaken.detect(b, h, sorted(set(base) | set(head)))


def _policy_hits(tmp_path, after, before=POLICY):
    return [w for w in _found(tmp_path, {POLICY_REL: before}, {POLICY_REL: after}) if w.rule == "lock_set_smaller"]


def _dated_block(text):
    start = text.index("UNLISTED_DATED = {")
    return text[start:text.index("}\n", start) + 2]


def test_b7_the_current_policy_has_the_entry():
    assert DOCKER_LINE in POLICY
    assert weaken.policy_constants(POLICY)["UNLISTED_DATED"] == {"PR-07-DOCKER": date(2027, 2, 18)}


@pytest.mark.parametrize("after", [
    POLICY.replace(DOCKER_LINE, '"PR-07-DOCKER": (date(2099, 1, 1), '),                       # a later date
    POLICY.replace(DOCKER_LINE, '"PR-07-DOCKER": (date(2027, 2, 19), '),                      # one day later
    POLICY.replace(DOCKER_LINE, '"PR-07-DOCKER": (date(2027, 2, 18), "x"), "PR-99": (date(2027, 1, 1), '),   # a new entry
    POLICY.replace(DOCKER_LINE, '"PR-07-DOCKER": (date.today(), '),                           # not a fixed date
    POLICY.replace(DOCKER_LINE, '"PR-07-DOCKER": (FAR, '),                                    # a name
    POLICY.replace(DOCKER_LINE, '"PR-07-DOCKER": ("2099-01-01", '),                           # not a date() call
    POLICY.replace(DOCKER_LINE, '"PR-07-docker": (date(2027, 2, 18), '),                      # a key changed
    POLICY.replace(DOCKER_LINE, '**MORE, "PR-07-DOCKER": (date(2027, 2, 18), '),              # an unpacked dict
    POLICY.replace(_dated_block(POLICY), "UNLISTED_DATED = {}\n"),                            # the entry removed
    POLICY.replace(_dated_block(POLICY), ""),                                                 # the table removed
    POLICY.replace(_dated_block(POLICY), "UNLISTED_DATED = dict(MORE)\n"),                    # not a dict literal
    POLICY + '\nUNLISTED_DATED = {"PR-07-DOCKER": (date(2099, 1, 1), "later")}\n',            # set again below
    POLICY.replace(DOCKER_LINE, '"PR-07-DOCKER": (other.date(2027, 2, 18), '),               # not the bare name
    POLICY + '\ndate = None\n',                                                              # date rebound
    POLICY.replace("from datetime import date, datetime", "from datetime import datetime\nfrom other import date"),
    POLICY + '\nUNLISTED_DATED["PR-07-DOCKER"] = (date(2099, 1, 1), "x")\n',                  # changed after
    POLICY + '\nUNLISTED_DATED.update({"PR-99": (date(2027, 1, 1), "x")})\n',
    POLICY + '\nUNLISTED_DATED |= {}\n',
    POLICY + '\ndel UNLISTED_DATED["PR-07-DOCKER"]\n',
    POLICY + '\ndef f():\n    global UNLISTED_DATED\n    UNLISTED_DATED = {}\n',
])
def test_b7_a_later_date_new_entry_or_removal_is_a_weakening(tmp_path, after):
    assert after != POLICY
    hits = _policy_hits(tmp_path, after)
    assert any("UNLISTED_DATED" in w.detail for w in hits), hits


@pytest.mark.parametrize("after", [
    POLICY.replace(DOCKER_LINE, '"PR-07-DOCKER": (date(2027, 1, 20), '),                      # an earlier date
    POLICY.replace("Dockerfiles and compose files: warns until the date",
                   "Dockerfiles and compose files warn until the date"),                          # the note only
])
def test_b7_an_earlier_date_or_a_note_is_not(tmp_path, after):
    assert after != POLICY
    assert _policy_hits(tmp_path, after) == []


@pytest.mark.parametrize("extra", ['LOCKED.discard("WF-01")', 'LOCKED -= {"WF-01"}', 'MAX_WARN_DAYS += 1',
                                   'MAX_LIFE_DAYS["x"] = 999'])
def test_b7_any_lock_table_changed_after_its_literal_is_seen(tmp_path, extra):
    assert _policy_hits(tmp_path, POLICY + "\n" + extra + "\n")


def test_b7_reading_a_table_is_not_a_change():
    assert weaken.policy_constants(POLICY + "\nX = UNLISTED_DATED.get('a'), sorted(LOCKED), UNLISTED_DATED['PR-07-DOCKER']\n") \
        == weaken.policy_constants(POLICY)


def test_b7_a_table_the_base_lacks_is_a_weakening_when_it_has_entries(tmp_path):
    before = POLICY.replace(_dated_block(POLICY), "")
    assert any("UNLISTED_DATED" in w.detail for w in _policy_hits(tmp_path, POLICY, before=before))
    assert _policy_hits(tmp_path / "e", before + "\nUNLISTED_DATED = {}\n", before=before) == []


def test_b7_the_agent_protected_path_sees_a_date_change():
    """botpr refuses an agent's policy.py change when policy_constants differ: a later and an earlier date
    both differ (any lock-table change is a person's); a note does not."""
    later = POLICY.replace(DOCKER_LINE, '"PR-07-DOCKER": (date(2099, 1, 1), ')
    earlier = POLICY.replace(DOCKER_LINE, '"PR-07-DOCKER": (date(2027, 1, 20), ')
    note = POLICY.replace("Dockerfiles and compose files: warns", "Dockerfiles and compose files warn")
    assert weaken.policy_constants(POLICY) != weaken.policy_constants(later)
    assert weaken.policy_constants(POLICY) != weaken.policy_constants(earlier)
    assert weaken.policy_constants(POLICY) == weaken.policy_constants(note)


# ---------------------------------------------------------------- rollout.yml: an entry taken out

ROLL = """version: 1
default: block
gates:
  PR-02: { mode: block }
  PR-07-DOCKER: { mode: "warn-until:2027-01-10" }
  HX-COVERAGE: { mode: block }
  WF-02: { mode: block }
"""


def _roll_hits(tmp_path, before, after, rel=".harness/rollout.yml"):
    return [w for w in _found(tmp_path, {rel: before}, {rel: after}) if w.rule == "rollout_loosened"]


def _drop(text, gid):
    return "".join(line for line in text.splitlines(True) if not line.strip().startswith(f"{gid}:"))


@pytest.mark.parametrize("gid", ["PR-07-DOCKER", "HX-COVERAGE", "WF-02"])
@pytest.mark.parametrize("rel", [".harness/rollout.yml", "harness/templates/settings/rollout.yml", "harness/config/rollout.yml"])
def test_rollout_an_entry_taken_out_uses_the_unlisted_default(tmp_path, gid, rel):
    """Unlisted, PR-07-DOCKER warns until policy.UNLISTED_DATED's date (later than 2027-01-10),
    HX-COVERAGE warns (UNLISTED_4_0) and WF-02 is block-new: each is looser than the listed mode."""
    hits = _roll_hits(tmp_path, ROLL, _drop(ROLL, gid), rel)
    assert any(w.detail.startswith(gid + ":") for w in hits), hits


def test_rollout_an_entry_taken_out_that_was_looser_is_fine(tmp_path):
    before = ROLL.replace("warn-until:2027-01-10", "warn-until:2027-03-01")
    assert _roll_hits(tmp_path, before, _drop(before, "PR-07-DOCKER")) == []
    assert _roll_hits(tmp_path / "b", ROLL, _drop(ROLL, "PR-02")) == []


def test_rollout_an_entry_added_over_the_unlisted_default(tmp_path):
    """Listing PR-07-DOCKER with a later date than the unlisted one is looser; an earlier one is not."""
    base = _drop(ROLL, "PR-07-DOCKER")
    later = base + '  PR-07-DOCKER: { mode: "warn-until:2027-03-01" }\n'
    earlier = base + '  PR-07-DOCKER: { mode: "warn-until:2027-01-05" }\n'
    assert _roll_hits(tmp_path, base, later)
    assert _roll_hits(tmp_path / "e", base, earlier) == []


@pytest.mark.parametrize("value", ['"2027-01-0x"', '"01/01/2099"', '"2027-01-1"', '"2026"'])
def test_rollout_a_date_that_is_not_a_date_is_a_weakening(tmp_path, value):
    """Each value sorts before the base date as text (the old text comparison saw no change)."""
    before = ROLL.replace("PR-02: { mode: block }", "PR-02: { mode: block-new, backlog_blocks_from: 2027-01-10 }")
    after = before.replace("backlog_blocks_from: 2027-01-10", f"backlog_blocks_from: {value}")
    assert _roll_hits(tmp_path, before, after)


def test_rollout_a_date_compares_as_a_date(tmp_path):
    """The same day written as a date and time is not later (the old text comparison said it was); an
    unchanged value is no change."""
    before = ROLL.replace("PR-02: { mode: block }", "PR-02: { mode: block-new, backlog_blocks_from: 2027-01-10 }")
    assert _roll_hits(tmp_path, before, before.replace("2027-01-10 }", "2027-01-10 23:00:00 }")) == []
    assert _roll_hits(tmp_path / "e", before, before.replace("2027-01-10 }", '"2027-01-09" }')) == []
    assert _roll_hits(tmp_path / "l", before, before.replace("2027-01-10 }", '"2027-01-11" }'))
    odd = before.replace("2027-01-10 }", '"soon" }')
    assert _roll_hits(tmp_path / "u", odd, odd + "  PR-03: { mode: block }\n") == []


def policy_paths_checks():
    from harnesslib import paths
    return paths.central_config() / "checks.yml"


def test_rollout_unlisted_modes_equal_the_gates(monkeypatch):
    """weaken._unlisted reads policy.py as data (the integrity jobs never import policy.py); it must give
    the mode policy.Rollout.gate gives for every check with no rollout.yml entry."""
    from harnesslib import agentadded, policy
    added = {e.check: e.backlog_blocks_from for e in agentadded.load_central().of("checks")}
    # 4.0.0-beta.7 (review of #371, S8): with the shipped registry's warn_until dates too, so this fails the day the
    # first date ships and weaken._unlisted (locked) does not know it yet.
    until = policy.load_registry(policy_paths_checks()).warn_until()
    r = policy.Rollout(0.0, {}, policy.Gate("default", "block"), agent_added=added, registry_until=until)
    ids = (set(policy.UNLISTED_4_0) | set(policy.UNLISTED_DATED) | set(added) | set(until)
           | {"WF-02", "GH-ACCESS", "PR-02", "PR-04"})
    for cid in sorted(ids):
        g = r.gate(cid)
        want = {"mode": f"warn-until:{g.until.isoformat()}" if g.kind == "warn-until" else g.kind}
        if g.backlog_blocks_from is not None:
            want["backlog_blocks_from"] = g.backlog_blocks_from
        got = weaken._unlisted(cid)
        got = {k: v for k, v in got.items() if v is not None}
        assert got == want, cid


def test_rollout_an_agent_added_check_taken_out(tmp_path, monkeypatch):
    """A check the agent-added registry holds: unlisted it is block-new with the registry's backlog date."""
    reg = tmp_path / "cfg"
    reg.mkdir()
    (reg / "agent-added.yml").write_text("version: 1\nchecks:\n  - { check: HX-NEW, added: 2026-12-01, "
                                         "backlog_blocks_from: 2027-04-01 }\nrules:\nscans:\n")
    from harnesslib import paths
    monkeypatch.setattr(paths, "central_config", lambda: reg)
    assert weaken._unlisted("HX-NEW") == {"mode": "block-new", "backlog_blocks_from": date(2027, 4, 1)}
    before = ROLL + "  HX-NEW: { mode: block-new, backlog_blocks_from: 2027-02-01 }\n"
    assert _roll_hits(tmp_path / "a", before, _drop(before, "HX-NEW"))
    before = ROLL + "  HX-NEW: { mode: block-new, backlog_blocks_from: 2027-05-01 }\n"
    assert _roll_hits(tmp_path / "b", before, _drop(before, "HX-NEW")) == []


def test_weaken_never_imports_policy():
    """The integrity jobs run weaken from the base branch and never load policy.py (test_400_b5a_wiring m5)."""
    import ast
    tree = ast.parse((HARNESS / "lib/harnesslib/weaken.py").read_text())
    names = [a.name for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) for a in n.names]
    assert "policy" not in names and "agentadded" not in names


# ---------------------------------------------------------------- B7 review: the binding count

@pytest.mark.parametrize("extra", [
    'if True:\n    UNLISTED_DATED = {"PR-07-DOCKER": (date(2099, 1, 1), "x")}',
    'try:\n    UNLISTED_DATED = {}\nexcept Exception:\n    pass',
    'for UNLISTED_DATED in [{}]:\n    pass',
    'with open(__file__) as UNLISTED_DATED:\n    pass',
    'while False:\n    UNLISTED_DATED = {}',
    'UNLISTED_DATED, X = {}, 1',
    '(UNLISTED_DATED := {})',
    'from os import UNLISTED_DATED',
    'import os as UNLISTED_DATED',
    'from os import *',
    'ALIAS = UNLISTED_DATED',
    'f(UNLISTED_DATED)',
    'dict.update(UNLISTED_DATED, {"PR-99": (date(2027, 1, 1), "x")})',
    'globals()["UNLISTED_DATED"] = {}',
    'def f():\n    global UNLISTED_DATED\n    UNLISTED_DATED = {}',
    'class UNLISTED_DATED:\n    pass',
    'X = UNLISTED_DATED or {}',
])
def test_b7r_any_other_binding_or_use_of_a_table_is_seen(tmp_path, extra):
    after = POLICY + "\n" + extra + "\n"
    assert weaken.policy_constants(after)["UNLISTED_DATED"] != weaken.policy_constants(POLICY)["UNLISTED_DATED"]
    assert any("UNLISTED_DATED" in w.detail for w in _policy_hits(tmp_path, after)), extra


@pytest.mark.parametrize("extra", ['if True:\n    LOCKED = frozenset()', 'from x import LOCKED', 'f(LOCKED)',
                                   'for MAX_WARN_DAYS in [999]:\n    pass'])
def test_b7r_other_lock_tables_by_count_too(tmp_path, extra):
    assert _policy_hits(tmp_path, POLICY + "\n" + extra + "\n"), extra


@pytest.mark.parametrize("extra", [
    'while False:\n    date = None',
    'match 1:\n    case date:\n        pass',
    '(date := None)',
    'if True:\n    from other import date',
    'try:\n    pass\nexcept Exception:\n    def date(*a):\n        return None',
    'def f():\n    global date\n    date = None',
    'from os import *',
    'globals()["date"] = None',
    'X = [1 for date in range(3)] if False else (date := None)',
])
def test_b7r_date_bound_again_anywhere_is_not_a_fixed_date(tmp_path, extra):
    after = POLICY + "\n" + extra + "\n"
    assert weaken.policy_constants(after)["UNLISTED_DATED"] == weaken._NOT_A_DATE
    assert any("UNLISTED_DATED" in w.detail for w in _policy_hits(tmp_path, after)), extra


@pytest.mark.parametrize("extra", [
    'def f(date):\n    return date',                                # a parameter
    'def f():\n    date = 1\n    return [date for date in range(2)]',   # a local and a comprehension variable
    'class C:\n    date = None',                                  # a class attribute
    'def g(x=UNLISTED_DATED.get("a")):\n    return sorted(LOCKED) + [k for k in UNLISTED_DATED]',
    'Y = "PR-04" in LOCKED and len(UNLISTED_4_0) > 0 and MAX_WARN_DAYS + 1',
    'Z = LOCKED | {"x"}',
])
def test_b7r_reads_and_locals_are_not_a_change(tmp_path, extra):
    after = POLICY + "\n" + extra + "\n"
    assert weaken.policy_constants(after) == weaken.policy_constants(POLICY)
    assert _policy_hits(tmp_path, after) == []


def test_b7r_a_base_marker_does_not_hide_a_further_change(tmp_path):
    """The base already holds a value that is not a fixed date: the head changing it is still a hit."""
    before = POLICY.replace(DOCKER_LINE, '"PR-07-DOCKER": (FAR, ')
    after = POLICY.replace(DOCKER_LINE, '"PR-07-DOCKER": (OTHER, ')
    assert any("UNLISTED_DATED" in w.detail for w in _policy_hits(tmp_path, after, before=before))
    before = POLICY + "\nf(LOCKED)\n"
    assert _policy_hits(tmp_path / "s", before + "g(LOCKED)\n", before=before)


def test_unlisted_a_registry_that_does_not_parse_is_unreadable(tmp_path, monkeypatch):
    reg = tmp_path / "cfg"
    reg.mkdir()
    (reg / "agent-added.yml").write_text("checks: [\n")
    from harnesslib import paths
    monkeypatch.setattr(paths, "central_config", lambda: reg)
    found = _found(tmp_path / "r", {".harness/rollout.yml": ROLL}, {".harness/rollout.yml": _drop(ROLL, "PR-02")})
    assert [w.rule for w in found] == ["unreadable"] and "does not parse" in found[0].detail


def test_b4_an_empty_commit_list_is_an_error(monkeypatch):
    ev = event(base_ref="feature/v4")
    monkeypatch.setattr(prclass, "commits", lambda gh, repo, n, event=None: [])
    _events, error = pinject.events_of(_ctx(None, ev))
    assert "no commit listed" in error


def test_every_shipped_lock_table_reads_as_its_literal():
    """An edit that makes a table of the shipped policy.py anything but its one literal turns this red
    (weaken would then read it as changed, and _unlisted would refuse to guess)."""
    consts = weaken.policy_constants(POLICY)
    assert set(consts) == set(weaken.LOCK_NAMES)
    for name, v in consts.items():
        assert not isinstance(v, tuple) and v != weaken._NOT_A_DATE, name
        if isinstance(v, dict):
            assert weaken._NOT_A_DATE not in v.values(), name


@pytest.mark.parametrize("extra", ['f(UNLISTED_4_0)', 'f(LOCKED)', 'UNLISTED_DATED["PR-07-DOCKER"] = (FAR, "x")'])
def test_unlisted_refuses_a_running_table_that_is_not_its_literal(tmp_path, monkeypatch, extra):
    lib = tmp_path / "lib"
    lib.mkdir()
    (lib / "policy.py").write_text(POLICY + "\n" + extra + "\n")
    monkeypatch.setattr(weaken, "__file__", str(lib / "weaken.py"))
    with pytest.raises(weaken._Unreadable):
        weaken._unlisted("PR-02")


@pytest.mark.parametrize("extra", ['X = sys.modules', 'X = f.__globals__', 'import builtins as b',
                                   'X = __builtins__', 'X = frame.f_globals'])
def test_b7r_names_reached_indirectly_poison_the_count(extra):
    assert weaken.policy_constants(POLICY + "\n" + extra + "\n")["LOCKED"] != weaken.policy_constants(POLICY)["LOCKED"]


def test_b7r_a_policy_nested_too_deeply_is_unreadable():
    deep = POLICY + "\nX = " + "(" * 5000 + "1" + ")" * 5000 + "\n"
    with pytest.raises(weaken._Unreadable):
        weaken.policy_constants(deep)
