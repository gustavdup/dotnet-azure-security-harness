"""4.0.0-beta.5 FR12-3: a pull request cannot pin the harness back to an older release.

The review's PoC: a product repo pull request changes only the gate caller's `uses:` line from the
current release back to v4.0.0-beta.4. A pull_request run takes the head's caller, so beta.4's gate (its
WF-01 included) judged the pull request and a secret beta.5's PR-04 finds passed. The fix has two parts:

- WF-01 wf-harness-downgrade (guards.pin_downgrade_problems): every release from this one on refuses a
  pin older than the base commit's;
- the pin check (pincheck.check, from the caller pin-check.yml on pull_request_target, so its file and
  pin come from the base branch): refuses the downgrade whatever release the head pins, as the PR
  cannot change which harness runs it. An intentional rollback is a person's pull request with the
  label harness-pin-rollback, added by someone with write access.
"""
from __future__ import annotations

import base64
from pathlib import Path

import yaml

from harnesslib import guards as G
from harnesslib import install
from harnesslib import pincheck as PC

ROOT = Path(__file__).resolve().parents[2]
SRC = "acme/harness"
REPO = "team/app"
B3, B4, B5, B10 = "3" * 40, "4" * 40, "5" * 40, "a" * 40
TAGS = {"v4.0.0-beta.3": B3, "v4.0.0-beta.4": B4, "v4.0.0-beta.5": B5, "v4.0.0-beta.10": B10}
HEAD, BASE = "e" * 40, "b" * 40


def callers(sha: str, version: str, only: str | None = None) -> dict[str, str]:
    out = {}
    for f in sorted((ROOT / "harness/templates/caller").glob("*.yml")):
        if only and f.name != only:
            continue
        out[f".github/workflows/{f.name}"] = f.read_text().replace("OWNER/HARNESS", SRC).replace(
            "CHANGE-ME-40-char-commit-sha # vX.Y.Z", f"{sha} # v{version}")
    return out


class FakeGitHub:
    """The harness source's tags and releases, and the product repo's commits, files and label history."""

    def __init__(self, trees: dict[str, dict[str, str]], events=None, roles=None):
        self.trees, self.events, self.roles = trees, events or [], roles or {}

    def __call__(self, path: str):
        p, _, query = path.partition("?")
        if p.startswith(f"/repos/{SRC}/git/ref/tags/"):
            t = p.rsplit("/", 1)[-1]
            return (200, {"object": {"type": "commit", "sha": TAGS[t]}}) if t in TAGS else (404, None)
        if p.startswith(f"/repos/{SRC}/releases/tags/"):
            t = p.rsplit("/", 1)[-1]
            return (200, {"tag_name": t, "draft": False, "prerelease": "-beta." in t}) if t in TAGS else (404, None)
        if p == f"/repos/{SRC}":
            return 200, {"full_name": SRC}
        if p.startswith(f"/repos/{REPO}/commits/"):
            return (200, {}) if p.rsplit("/", 1)[-1] in self.trees else (404, None)
        if p == f"/repos/{REPO}/contents/.github/workflows":
            ref = query.split("ref=")[-1]
            tree = self.trees.get(ref, {})
            if not tree:
                return 404, None
            return 200, [{"type": "file", "name": k.rsplit("/", 1)[-1]} for k in tree]
        if p.startswith(f"/repos/{REPO}/contents/.github/workflows/"):
            ref = query.split("ref=")[-1]
            name = ".github/workflows/" + p.rsplit("/", 1)[-1]
            text = self.trees.get(ref, {}).get(name)
            if text is None:
                return 404, None
            return 200, {"encoding": "base64", "content": base64.b64encode(text.encode()).decode()}
        if p.startswith(f"/repos/{REPO}/issues/") and p.endswith("/events"):
            return 200, self.events
        if p.startswith(f"/repos/{REPO}/collaborators/"):
            login = p.split("/")[-2]
            return (200, {"role_name": self.roles[login]}) if login in self.roles else (404, None)
        return 404, None


def event(labels=(), user="dev1", utype="User", number=7):
    return {"pull_request": {"number": number, "user": {"login": user, "type": utype},
                             "labels": [{"name": x} for x in labels],
                             "head": {"sha": HEAD}, "base": {"sha": BASE}}}


def labeled(by):
    return [{"event": "labeled", "label": {"name": G.PIN_ROLLBACK_LABEL}, "actor": {"login": by}}]


def run(head, base=None, ev=None, events=None, roles=None):
    base = callers(B5, "4.0.0-beta.5") if base is None else base
    gh = FakeGitHub({HEAD: head, BASE: base}, events, roles)
    return PC.check(ev or event(), REPO, BASE, SRC, gh, gh, [])


def downgraded():
    head = callers(B5, "4.0.0-beta.5")
    head.update(callers(B4, "4.0.0-beta.4", only="pr-gate.yml"))
    return head


# ---------------------------------------------------------------- the PoC, as the pin check sees it

def test_poc_gate_caller_back_at_beta4_is_refused_by_the_pin_check():
    code, lines = run(downgraded())
    assert code == 1, lines
    assert any("v4.0.0-beta.4 is older than the base commit's v4.0.0-beta.5 of pr-gate.yml" in x for x in lines), lines


def test_the_same_head_passes_old_wf01_alone_but_not_the_new_rule():
    # What the review showed: release_pin_problems accepts any published release.
    head, base = downgraded(), callers(B5, "4.0.0-beta.5")
    assert G.release_pin_problems(head, SRC, FakeGitHub({})) == []
    probs = G.pin_downgrade_problems(head, base, SRC)
    assert [p.rule for p in probs] == ["wf-harness-downgrade"]


def test_a_renamed_caller_is_matched_by_the_workflow_it_calls():
    head = callers(B5, "4.0.0-beta.5")
    gate = head.pop(".github/workflows/pr-gate.yml")
    head[".github/workflows/security.yml"] = gate.replace(f"{B5} # v4.0.0-beta.5", f"{B4} # v4.0.0-beta.4")
    code, lines = run(head)
    assert code == 1 and any("security.yml" in x and "older than" in x for x in lines), lines


def test_a_lying_version_comment_is_refused():
    # beta.4's commit with a beta.5 comment: not the beta.5 release commit.
    head = callers(B5, "4.0.0-beta.5")
    head.update(callers(B4, "4.0.0-beta.5", only="pr-gate.yml"))
    code, lines = run(head)
    assert code == 1 and any("not a published harness release" in x for x in lines), lines


def test_release_order_not_string_order():
    # "4.0.0-beta.10" sorts before "4.0.0-beta.5" as text; it is the newer release.
    head = callers(B10, "4.0.0-beta.10")
    assert run(head)[0] == 0
    assert G.pin_downgrade_problems(callers(B5, "4.0.0-beta.5"), callers(B10, "4.0.0-beta.10"), SRC)


def test_upgrade_unchanged_and_first_install_pass():
    assert run(callers(B5, "4.0.0-beta.5"))[0] == 0
    assert run(callers(B10, "4.0.0-beta.10"))[0] == 0
    assert run(callers(B4, "4.0.0-beta.4"), base={})[0] == 0     # the base has no caller yet


def test_a_new_caller_at_an_older_release_than_the_base_has_is_refused():
    base = callers(B5, "4.0.0-beta.5")
    base.pop(".github/workflows/full-scan.yml")
    head = dict(base)
    head.update(callers(B3, "4.0.0-beta.3", only="full-scan.yml"))
    code, lines = run(head, base=base)
    assert code == 1 and any("full-scan.yml" in x for x in lines), lines


def test_head_files_that_cannot_be_read_are_never_a_pass():
    gh = FakeGitHub({BASE: callers(B5, "4.0.0-beta.5")})          # the head commit is unknown
    code, lines = PC.check(event(), REPO, BASE, SRC, gh, gh, [])
    assert code == 3 and "could not check" in lines[0]


def test_dropping_the_harness_gate_call_is_refused_even_with_the_rollback_label():
    head = callers(B5, "4.0.0-beta.5")
    head[".github/workflows/pr-gate.yml"] = head[".github/workflows/pr-gate.yml"].replace(
        f"{SRC}/.github/workflows/pr-gate.yml@{B5} # v4.0.0-beta.5", "./.github/workflows/fake-gate.yml")
    code, lines = run(head, ev=event([G.PIN_ROLLBACK_LABEL]), events=labeled("lead1"), roles={"lead1": "admin"})
    assert code == 1 and any("no longer does" in x for x in lines), lines


# ---------------------------------------------------------------- the rollback exception

def test_a_person_rollback_labelled_by_a_writer_passes():
    code, lines = run(downgraded(), ev=event([G.PIN_ROLLBACK_LABEL]), events=labeled("lead1"), roles={"lead1": "write"})
    assert code == 0 and "intentional rollback" in lines[0], lines


def test_rollback_label_added_by_a_triage_user_is_refused():
    code, lines = run(downgraded(), ev=event([G.PIN_ROLLBACK_LABEL]), events=labeled("helper"), roles={"helper": "triage"})
    assert code == 1 and any("needs write or more" in x for x in lines), lines


def test_rollback_label_on_a_bot_or_agent_pull_request_is_refused():
    for user, utype in (("dependabot[bot]", "Bot"), ("harness-si[bot]", "Bot"), ("copilot-swe-agent", "User")):
        code, lines = run(downgraded(), ev=event([G.PIN_ROLLBACK_LABEL], user=user, utype=utype),
                          events=labeled("lead1"), roles={"lead1": "admin"})
        assert code == 1 and any("not a person" in x for x in lines), (user, lines)


def test_rollback_without_the_label_or_with_unreadable_history_is_refused():
    assert run(downgraded(), events=labeled("lead1"), roles={"lead1": "admin"})[0] == 1
    code, lines = run(downgraded(), ev=event([G.PIN_ROLLBACK_LABEL]), events=[], roles={"lead1": "admin"})
    assert code == 1 and any("could not be read" in x for x in lines), lines


def test_the_label_never_excuses_a_pin_that_is_no_release():
    head = callers(B5, "4.0.0-beta.5")
    head.update(callers("1" * 40, "4.0.0-beta.4", only="pr-gate.yml"))
    code, _ = run(head, ev=event([G.PIN_ROLLBACK_LABEL]), events=labeled("lead1"), roles={"lead1": "admin"})
    assert code == 1


# ---------------------------------------------------------------- WF-01 and the caller

def test_wf01_accepts_the_pin_check_caller_under_pull_request_target_and_nothing_near_it():
    files = callers(B5, "4.0.0-beta.5")
    o = G.workflow_hardening(files, harness_source=SRC, channel="beta")
    assert not [f for f in o.findings if f.get("rule") in ("wf-pull-request-target", "wf-si-prt-split")], o.detail
    pc = yaml.safe_load(files[".github/workflows/pin-check.yml"])
    assert G._prt_accepted(".github/workflows/pin-check.yml", pc, SRC)
    # A step of its own, another workflow, or an unpinned ref: refused.
    bad = yaml.safe_load(files[".github/workflows/pin-check.yml"])
    bad["jobs"]["extra"] = {"runs-on": "ubuntu-24.04", "steps": [{"run": "echo hi"}]}
    assert not G._prt_accepted("x.yml", bad, SRC)
    bad = yaml.safe_load(files[".github/workflows/pin-check.yml"])
    bad["jobs"]["harness"]["uses"] = f"{SRC}/.github/workflows/pr-gate.yml@{B5}"
    assert not G._prt_accepted("x.yml", bad, SRC)
    bad["jobs"]["harness"]["uses"] = f"{SRC}/.github/workflows/pin-check.yml@main"
    assert not G._prt_accepted("x.yml", bad, SRC)


def test_the_caller_template_runs_on_pull_request_target_only_with_the_rollback_events():
    tpl = yaml.safe_load((ROOT / "harness/templates/caller/pin-check.yml").read_text())
    on = tpl[True]
    assert set(on) == {"pull_request_target"}
    assert {"opened", "synchronize", "reopened", "edited", "labeled", "unlabeled"} <= set(on["pull_request_target"]["types"])
    assert tpl["permissions"] == {} and tpl["jobs"]["harness"]["name"] == "Harness pin check"
    assert "contents: write" not in (ROOT / "harness/templates/caller/pin-check.yml").read_text()


def test_the_reusable_workflow_never_checks_out_and_names_the_required_check():
    text = (ROOT / ".github/workflows/pin-check.yml").read_text()
    wf = yaml.safe_load(text)
    assert set(wf[True]) == {"workflow_call"}
    job = wf["jobs"]["pin-check"]
    assert job["name"] == "Pin not older than the base"
    assert not any("actions/checkout" in str(s.get("uses", "")) for s in job["steps"])
    assert all(v in ("read",) for v in job["permissions"].values())
    assert sum(1 for ln in text.splitlines() if ln.startswith("  HARNESS_IMAGE:") and ln.endswith("# harness-image")) == 1


def test_wf01_wires_the_downgrade_rule_with_the_base_commit():
    src = (ROOT / "harness/lib/harnesslib/__main__.py").read_text()
    assert "guards.pin_downgrade_problems(files, base_files, source)" in src
    assert "wf-harness-downgrade" in (ROOT / "harness/config/fix-hints.yml").read_text()


def test_install_callers_adds_the_pin_check_caller_by_default():
    assert "pin-check.yml" not in install.OPTIONAL
    assert "pin-check.yml" in G.HARNESS_WORKFLOWS


# ---------------------------------------------------------------- the entry point the workflow runs

def _main_env(monkeypatch, tmp_path, head, ev):
    import json
    home = tmp_path / "home"
    home.mkdir(exist_ok=True)
    (home / "SOURCE").write_text(SRC + "\n")
    evp = tmp_path / "event.json"
    evp.write_text(json.dumps(ev))
    summary = tmp_path / "summary.md"
    monkeypatch.setenv("HARNESS_HOME", str(home))
    monkeypatch.delenv("HARNESS_CENTRAL", raising=False)
    monkeypatch.setenv("GITHUB_EVENT_PATH", str(evp))
    monkeypatch.setenv("GITHUB_REPOSITORY", REPO)
    # Under pull_request_target GITHUB_SHA is the base branch's tip: the pins are compared with it.
    monkeypatch.setenv("GITHUB_SHA", BASE)
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    monkeypatch.setenv("HARNESS_AGENT_LOGINS", "")
    trees = {HEAD: head, BASE: callers(B5, "4.0.0-beta.5")}
    gh = FakeGitHub(trees)
    monkeypatch.setattr(G, "_release_lookup", lambda harness=True: gh)
    return summary


def test_main_reads_the_event_source_and_base_tip_and_writes_the_summary(monkeypatch, tmp_path, capsys):
    ev = event()
    ev["pull_request"]["base"]["sha"] = "0" * 40      # an older base commit in the payload: GITHUB_SHA wins
    summary = _main_env(monkeypatch, tmp_path, downgraded(), ev)
    assert PC.main() == 1
    out = capsys.readouterr().out
    assert "::error title=Harness pin check::fail:" in out and "older than the base" in out
    assert "## Harness pin check" in summary.read_text()
    summary = _main_env(monkeypatch, tmp_path, callers(B5, "4.0.0-beta.5"), event())
    assert PC.main() == 0
    monkeypatch.setenv("GITHUB_EVENT_PATH", str(tmp_path / "missing.json"))
    assert PC.main() == 3


def test_main_without_a_harness_source_never_passes(monkeypatch, tmp_path):
    _main_env(monkeypatch, tmp_path, callers(B5, "4.0.0-beta.5"), event())
    (tmp_path / "home" / "SOURCE").unlink()
    assert PC.main() == 3


# ---------------------------------------------------------------- GH-GATEPROOF: a warning, no status change

def test_gateproof_names_a_pin_that_moved_back_on_the_default_branch():
    import test_331_N_gateproof as N

    from harnesslib import gateproof as GP
    old_tip, new_tip = "c" * 40, "d" * 40
    files = FakeGitHub({old_tip: callers(B5, "4.0.0-beta.5"), new_tip: downgraded()})

    class Gh(N.Gh):
        def __call__(self, path):
            if "/contents/" in path or "/commits/" in path:
                code, body = files(path.replace(f"/repos/{N.REPO}/", f"/repos/{REPO}/"))
                return code, body, None
            return super().__call__(path)
    gh = Gh(pulls=[N.pr(7, "h7", new_tip)], activity=[dict(N.update(new_tip), before=old_tip)],
            runs={"h7": [N.run(1, "h7", "pull_request")], new_tip: [N.run(2, new_tip, "push")]}, jobs={1: N.final()})
    o = GP.check(gh, N.REPO, N.NOW, source=SRC)
    assert o.status == "PASS" and "a harness pin moved back" in o.detail and "v4.0.0-beta.4" in o.detail, o.detail
    assert "moved back" not in GP.check(gh, N.REPO, N.NOW).detail          # no source (the harness repo): nothing read
    files.trees[new_tip] = callers(B10, "4.0.0-beta.10")
    assert "moved back" not in GP.check(gh, N.REPO, N.NOW, source=SRC).detail


def test_repo_baseline_creates_the_rollback_label():
    import sys
    sys.path.insert(0, str(ROOT / "harness/github/repo-baseline"))
    from repobaseline import config as RB
    assert G.PIN_ROLLBACK_LABEL in {x["name"] for x in RB.HARNESS_LABELS}
    cfg = RB.parse_config({"labels": {"self_improve": False}}, "")
    assert G.PIN_ROLLBACK_LABEL in {x["name"] for x in cfg["labels"]["required"]}
    assert all(len(x["description"]) <= 100 for x in RB.HARNESS_LABELS)


def test_the_pin_check_code_is_agent_locked():
    from harnesslib import agentpaths
    for path in ("harness/lib/harnesslib/pincheck.py", ".github/workflows/pin-check.yml",
                 "harness/templates/caller/pin-check.yml"):
        assert agentpaths.locked_by(path, harness_repo=True), path
