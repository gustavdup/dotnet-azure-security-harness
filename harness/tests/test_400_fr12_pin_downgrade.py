"""4.0.0-beta.5 FR12-3: a pull request cannot pin the harness back to an older release.

The review's PoC: a product repo pull request changes only the gate caller's `uses:` line from the
current release back to v4.0.0-beta.4. A pull_request run takes the head's caller, so beta.4's gate (its
WF-01 included) judged the pull request and a secret beta.5's PR-04 finds passed. The fix has two parts:

- WF-01 wf-harness-downgrade (guards.pin_downgrade_problems): every release from this one on refuses a
  pin older than the base commit's;
- the pin check (pincheck.check, from the caller pin-check.yml on pull_request_target, so its file and
  pin come from the default branch): refuses the downgrade on the pull request's merge commit whatever
  release the head pins. An intentional rollback is a person's pull request with the label
  harness-pin-rollback whose latest commit someone else with write access approved.

Review of #324 (each PoC a test below): M1 the contents API lists at most 1,000 entries (the check now
reads git trees), M2 the caller moved off pull_request_target, S1 a job posing as the check, S2 an
approval for an older commit, S3 label history (no longer read), S4 symlinks, S5 decoys and tag calls,
S6 a branch that only lags behind the default branch.
"""
from __future__ import annotations

import base64
from pathlib import Path

import yaml

from harnesslib import guards as G
from harnesslib import install
from harnesslib import pincheck as PC
from harnesslib import wfregistry as WR

ROOT = Path(__file__).resolve().parents[2]
SRC = "acme/harness"
REPO = "team/app"
B3, B4, B5, B10 = "3" * 40, "4" * 40, "5" * 40, "a" * 40
TAGS = {"v4.0.0-beta.3": B3, "v4.0.0-beta.4": B4, "v4.0.0-beta.5": B5, "v4.0.0-beta.10": B10}
HEAD, BASE, MERGE = "e" * 40, "b" * 40, "f" * 40
PCF = ".github/workflows/pin-check.yml"
NAME = "Harness pin check / Pin not older than the base"


def callers(sha: str, version: str, only: str | None = None) -> dict[str, str]:
    out = {}
    for f in sorted((ROOT / "harness/templates/caller").glob("*.yml")):
        if only and f.name != only:
            continue
        out[f".github/workflows/{f.name}"] = WR.compose(f.name, f.read_text(), ROOT / "harness").replace("OWNER/HARNESS", SRC).replace(
            "CHANGE-ME-40-char-commit-sha # vX.Y.Z", f"{sha} # v{version}")
    return out


class FakeGitHub:
    """The harness source's tags and releases, and the product repo through the git database API
    (commits, trees, blobs), the pull request, its labels and reviews, and collaborator access."""

    def __init__(self, trees, labels=(), reviews=(), roles=None, extra=None, truncated=(), pr=None, parents=None):
        self.trees, self.labels, self.reviews, self.roles = trees, list(labels), list(reviews), roles or {}
        self.extra, self.truncated = extra or {}, set(truncated)
        self.pr = pr if pr is not None else {"merge_commit_sha": MERGE, "mergeable": True}
        self.parents = parents or {MERGE: [BASE, HEAD]}
        self.paths = []
        self.templates, self.no_template = {}, set()

    def __call__(self, path: str):
        self.paths.append(path)
        p, _, query = path.partition("?")
        if p.startswith(f"/repos/{SRC}/git/ref/tags/"):
            t = p.rsplit("/", 1)[-1]
            return (200, {"object": {"type": "commit", "sha": TAGS[t]}}) if t in TAGS else (404, None)
        if p.startswith(f"/repos/{SRC}/releases/tags/"):
            t = p.rsplit("/", 1)[-1]
            return (200, {"tag_name": t, "draft": False, "prerelease": "-beta." in t}) if t in TAGS else (404, None)
        if p == f"/repos/{SRC}":
            return 200, {"full_name": SRC}
        if p.startswith(f"/repos/{SRC}/contents/harness/templates/caller/"):   # 4.0.0-beta.5 companion_called, gate_caller_problems
            ref = dict(x.split("=") for x in query.split("&") if "=" in x).get("ref", "")
            if ref not in TAGS.values() or ref in self.no_template:
                return 404, None
            text = self.templates.get(ref, (ROOT / p.split("/contents/", 1)[1]).read_text())
            return 200, {"encoding": "base64", "content": base64.b64encode(text.encode()).decode()}
        r = f"/repos/{REPO}"
        if p.startswith(f"{r}/git/commits/"):
            sha = p.rsplit("/", 1)[-1]
            if sha not in self.trees:
                return 404, None
            return 200, {"tree": {"sha": "T" + sha}, "parents": [{"sha": x} for x in self.parents.get(sha, [])]}
        if p.startswith(f"{r}/git/trees/"):
            t = p.rsplit("/", 1)[-1]
            kind, sha = t[0], t[1:]
            if sha not in self.trees:
                return 404, None
            if kind == "T":
                return 200, {"tree": [{"path": ".github", "type": "tree", "mode": "040000", "sha": "G" + sha}]}
            if kind == "G":
                return 200, {"tree": [{"path": "workflows", "type": "tree", "mode": "040000", "sha": "W" + sha}]}
            entries = [{"path": k.rsplit("/", 1)[-1], "type": "blob", "mode": "100644", "sha": f"B{sha}:{k.rsplit('/', 1)[-1]}"}
                       for k in self.trees[sha]]
            return 200, {"tree": entries + self.extra.get(sha, []), "truncated": sha in self.truncated}
        if p.startswith(f"{r}/git/blobs/B"):
            sha, _, name = p.rsplit("/", 1)[-1][1:].partition(":")
            text = self.trees.get(sha, {}).get(f".github/workflows/{name}")
            return (200, {"encoding": "base64", "content": base64.b64encode(text.encode()).decode()}) if text is not None else (404, None)
        if p.startswith(f"{r}/pulls/") and p.endswith("/reviews"):
            page = int(dict(x.split("=") for x in query.split("&")).get("page", "1"))
            return 200, self.reviews[(page - 1) * 100:page * 100]
        if p.startswith(f"{r}/pulls/"):
            return 200, self.pr
        if p.startswith(f"{r}/issues/") and p.endswith("/labels"):
            return 200, [{"name": x} for x in self.labels]
        if p.startswith(f"{r}/collaborators/"):
            login = p.split("/")[-2]
            return (200, {"role_name": self.roles[login]}) if login in self.roles else (404, None)
        return 404, None


def event(labels=(), user="dev1", utype="User", number=7):
    return {"pull_request": {"number": number, "user": {"login": user, "type": utype},
                             "labels": [{"name": x} for x in labels], "head": {"sha": HEAD}, "base": {"sha": BASE}}}


def approved(by, commit=HEAD, state="APPROVED", utype="User"):
    return {"user": {"login": by, "type": utype}, "state": state, "commit_id": commit}


ROLLBACK = dict(labels=[G.PIN_ROLLBACK_LABEL], reviews=[approved("lead1")], roles={"lead1": "write"})


def gh_for(head, base=None, **kw):
    base = callers(B5, "4.0.0-beta.5") if base is None else base
    return FakeGitHub({HEAD: head, MERGE: head, BASE: base}, **kw)


def run(head, base=None, ev=None, **kw):
    gh = gh_for(head, base, **kw)
    return PC.check(ev or event(), REPO, BASE, SRC, gh, gh, [], sleep=lambda s: None)


def downgraded():
    head = callers(B5, "4.0.0-beta.5")
    head.update(callers(B4, "4.0.0-beta.4", only="pr-gate.yml"))
    return head


def text(lines):
    return " | ".join(lines)


# ---------------------------------------------------------------- the PoC, as the pin check sees it

def test_poc_gate_caller_back_at_beta4_is_refused_by_the_pin_check():
    code, lines = run(downgraded())
    assert code == 1, lines
    assert "v4.0.0-beta.4 is older than the base commit's v4.0.0-beta.5 of pr-gate.yml" in text(lines)


def test_the_same_head_passes_old_wf01_alone_but_not_the_new_rule():
    head, base = downgraded(), callers(B5, "4.0.0-beta.5")
    assert G.release_pin_problems(head, SRC, FakeGitHub({})) == []
    assert {p.rule for p in G.pin_downgrade_problems(head, base, SRC)} == {"wf-harness-downgrade"}   # pr-gate and integrity calls


def test_a_renamed_caller_is_matched_by_the_workflow_it_calls():
    head = callers(B5, "4.0.0-beta.5")
    gate = head.pop(".github/workflows/pr-gate.yml")
    head[".github/workflows/security.yml"] = gate.replace(f"{B5} # v4.0.0-beta.5", f"{B4} # v4.0.0-beta.4")
    code, lines = run(head)
    assert code == 1 and "security.yml" in text(lines) and "older than" in text(lines), lines


def test_a_lying_version_comment_is_refused():
    head = callers(B5, "4.0.0-beta.5")
    head.update(callers(B4, "4.0.0-beta.5", only="pr-gate.yml"))
    code, lines = run(head)
    assert code == 1 and "not a published harness release" in text(lines), lines


def test_release_order_not_string_order():
    assert run(callers(B10, "4.0.0-beta.10"))[0] == 0
    assert G.pin_downgrade_problems(callers(B5, "4.0.0-beta.5"), callers(B10, "4.0.0-beta.10"), SRC)


def test_upgrade_unchanged_and_first_install_pass():
    assert run(callers(B5, "4.0.0-beta.5"))[0] == 0
    assert run(callers(B10, "4.0.0-beta.10"))[0] == 0
    assert run(callers(B4, "4.0.0-beta.4"), base={})[0] == 0     # the default branch has no caller yet


def test_a_new_caller_at_an_older_release_than_the_base_has_is_refused():
    base = callers(B5, "4.0.0-beta.5")
    base.pop(".github/workflows/full-scan.yml")
    head = dict(base)
    head.update(callers(B3, "4.0.0-beta.3", only="full-scan.yml"))
    code, lines = run(head, base=base)
    assert code == 1 and "full-scan.yml" in text(lines), lines


def test_unreadable_commits_are_never_a_pass():
    gh = FakeGitHub({BASE: callers(B5, "4.0.0-beta.5")})          # no merge commit
    code, lines = PC.check(event(), REPO, BASE, SRC, gh, gh, [], sleep=lambda s: None)
    assert code == 3 and "could not check" in lines[0]


def test_dropping_the_harness_gate_call_is_refused_even_with_a_rollback():
    head = callers(B5, "4.0.0-beta.5")
    head[".github/workflows/pr-gate.yml"] = head[".github/workflows/pr-gate.yml"].replace(
        f"{SRC}/.github/workflows/pr-gate.yml@{B5} # v4.0.0-beta.5", "./.github/workflows/fake-gate.yml")
    code, lines = run(head, ev=event(), **ROLLBACK)
    assert code == 1 and "no longer does" in text(lines), lines


# ---------------------------------------------------------------- review of #324

def test_m1_padding_past_the_contents_listing_cap_hides_nothing():
    # PoC A: 1,000 padding files, a decoy calling the new gate on workflow_dispatch, the gate back at
    # beta.4 and the pin check caller deleted. The git trees have no 1,000-entry cap.
    head = downgraded()
    head.pop(PCF)
    head[".github/workflows/0.yml"] = ("on: workflow_dispatch\npermissions: {}\njobs:\n  g:\n"
                                       f"    uses: {SRC}/.github/workflows/pr-gate.yml@{B5} # v4.0.0-beta.5\n")
    pad = [{"path": f"{i:04d}.txt", "type": "blob", "mode": "100644", "sha": "x"} for i in range(1000)]
    gh = gh_for(head)
    gh.extra = {MERGE: pad}
    code, lines = PC.check(event(), REPO, BASE, SRC, gh, gh, [], sleep=lambda s: None)
    assert code == 1 and "older than" in text(lines) and "no workflow calls" in text(lines), lines
    assert not any(p.startswith(f"/repos/{REPO}/contents/") for p in gh.paths)   # the product repo is read by git trees


def test_m1_a_truncated_tree_is_an_error():
    gh = gh_for(callers(B5, "4.0.0-beta.5"), truncated={MERGE})
    code, lines = PC.check(event(), REPO, BASE, SRC, gh, gh, [], sleep=lambda s: None)
    assert code == 3 and "too large" in text(lines)
    gh = gh_for(callers(B5, "4.0.0-beta.5"), truncated={BASE})            # the default branch's read too
    assert PC.check(event(), REPO, BASE, SRC, gh, gh, [], sleep=lambda s: None)[0] == 3


def test_s4_a_symlink_or_submodule_where_a_workflow_is_is_an_error():
    for entry in ({"path": "gate.yml", "type": "blob", "mode": "120000", "sha": "s"},
                  {"path": "gate.yaml", "type": "commit", "mode": "160000", "sha": "s"}):
        gh = gh_for(callers(B5, "4.0.0-beta.5"))
        gh.extra = {MERGE: [entry]}
        code, lines = PC.check(event(), REPO, BASE, SRC, gh, gh, [], sleep=lambda s: None)
        assert code == 3 and "not a plain file" in text(lines), entry


def test_m2_the_caller_moved_to_pull_request_or_skipped_or_deleted_is_refused():
    base = callers(B5, "4.0.0-beta.5")
    for change in (lambda t: t.replace("pull_request_target:", "pull_request:"),
                   lambda t: t.replace("    name: Harness pin check\n", "    name: Harness pin check\n    if: false\n"),
                   None):
        head = dict(base)
        if change is None:
            head.pop(PCF)
        else:
            head[PCF] = change(head[PCF])
            assert head[PCF] != base[PCF]
        code, lines = run(head)
        assert code == 1 and ("pin check caller" in text(lines) or "no workflow calls" in text(lines)), lines
    # WF-01 refuses the moved caller too (it had no rule for pin-check.yml on another trigger).
    moved = dict(base)
    moved[PCF] = moved[PCF].replace("pull_request_target:", "pull_request:")
    assert "wf-pin-check-caller" in {p.rule for p in G.harness_source_problems(moved, SRC, channel="beta")}


def test_m2_main_refuses_any_event_but_pull_request_target(monkeypatch, tmp_path):
    _main_env(monkeypatch, tmp_path, callers(B5, "4.0.0-beta.5"), event())
    monkeypatch.setenv("GITHUB_EVENT_NAME", "pull_request")
    assert PC.main() == 3


def test_s1_a_job_posing_as_the_required_check_is_refused_even_with_a_rollback():
    head = callers(B5, "4.0.0-beta.5")
    for name in (NAME, "Harness pin check", "${{ 'Harness pin check' }}"):
        h = dict(head)
        h[".github/workflows/fake.yml"] = ("on: pull_request\npermissions: {}\njobs:\n  x:\n"
                                           f"    name: \"{name}\"\n    runs-on: ubuntu-24.04\n    timeout-minutes: 1\n"
                                           "    steps:\n      - run: exit 0\n")
        code, lines = run(h, ev=event(), **ROLLBACK)
        assert code == 1 and "could report the pin check" in text(lines), (name, lines)
        assert "wf-pin-check-caller" in {p.rule for p in G.harness_source_problems(h, SRC, channel="beta")}


def test_s5_a_decoy_gate_and_tag_or_branch_calls_are_refused():
    head = callers(B5, "4.0.0-beta.5")
    head[".github/workflows/pr-gate.yml"] = head[".github/workflows/pr-gate.yml"].replace(
        "on:\n  pull_request:", "on:\n  workflow_dispatch:\n  x_pull_request:")
    code, lines = run(head)
    assert code == 1 and "no longer does" in text(lines), lines
    for ref in ("v4.0.0-beta.4", "main", "444444444444"):
        h = callers(B5, "4.0.0-beta.5")
        h[".github/workflows/pr-gate.yml"] = h[".github/workflows/pr-gate.yml"].replace(f"@{B5} # v4.0.0-beta.5", f"@{ref}")
        code, lines = run(h, ev=event(), **ROLLBACK)
        assert code == 1 and "not a release commit" in text(lines), (ref, lines)


def test_g_the_old_gate_through_a_wrapper_repo_with_a_decoy_or_a_skipped_call_is_refused():
    # PoC G: pr-gate.yml calls a wrapper in another repository (which calls the old gate), and a decoy
    # calls the new gate on workflow_dispatch. PoC G2: the new gate's call stays, skipped by if: false.
    import re
    base = callers(B5, "4.0.0-beta.5")
    wrap = "uses: someuser/ci-wrap/.github/workflows/g.yml@" + "e" * 40 + "\n"
    g = re.sub(r"uses: %s/\.github/workflows/pr-gate\.yml@\S+ # \S+\n    with:\n      settings-dir: \.harness\n"
               r"      draft-quick-checks: true[^\n]*\n" % re.escape(SRC), wrap, base[".github/workflows/pr-gate.yml"])
    assert "ci-wrap" in g
    decoy = dict(base)
    decoy[".github/workflows/pr-gate.yml"] = g
    decoy[".github/workflows/0.yml"] = ("on: workflow_dispatch\npermissions: {}\njobs:\n  harness:\n"
                                        f"    uses: {SRC}/.github/workflows/pr-gate.yml@{B5} # v4.0.0-beta.5\n")
    skipped = dict(base)
    skipped[".github/workflows/pr-gate.yml"] = g.replace("\n  verdict:\n", f"\n  keep:\n    if: false\n    uses: {SRC}/.github/"
                                                         f"workflows/pr-gate.yml@{B5} # v4.0.0-beta.5\n\n  verdict:\n", 1)
    for head in (decoy, skipped):
        for drop_caller in (False, True):
            h = {k: v for k, v in head.items() if not (drop_caller and k == PCF)}
            code, lines = run(h, ev=event(), **ROLLBACK)
            assert code == 1 and "no longer does" in text(lines), lines


def test_m1_staged_padding_then_a_deleted_caller_is_refused():
    # PoC stage 1: a first pull request adds only 1,000 padding files and a decoy (it may merge); the next
    # deletes pin-check.yml. With git trees the default branch's caller is still seen, so the second fails.
    pad = [{"path": f"{i:04d}.txt", "type": "blob", "mode": "100644", "sha": "x"} for i in range(1000)]
    base = callers(B5, "4.0.0-beta.5")
    head = {k: v for k, v in base.items() if k != PCF}
    gh = gh_for(head, base)
    gh.extra = {BASE: pad, MERGE: pad}
    code, lines = PC.check(event(), REPO, BASE, SRC, gh, gh, [], sleep=lambda s: None)
    assert code == 1 and "no workflow calls" in text(lines), lines


def test_s6_a_branch_that_only_lags_behind_the_default_branch_passes():
    # The head commit still has beta.4 (the default branch moved on), but the merge commit, which the gate
    # runs on, has the default branch's beta.5: no downgrade.
    gh = FakeGitHub({HEAD: callers(B4, "4.0.0-beta.4"), MERGE: callers(B5, "4.0.0-beta.5"), BASE: callers(B5, "4.0.0-beta.5")})
    assert PC.check(event(), REPO, BASE, SRC, gh, gh, [], sleep=lambda s: None)[0] == 0


def test_s6_a_merge_commit_for_an_older_push_or_conflicts_are_errors():
    gh = gh_for(callers(B5, "4.0.0-beta.5"), parents={MERGE: [BASE, "0" * 40]})
    slept = []
    code, lines = PC.check(event(), REPO, BASE, SRC, gh, gh, [], sleep=slept.append)
    assert code == 3 and "merge commit" in text(lines) and slept
    gh = gh_for(callers(B5, "4.0.0-beta.5"), pr={"merge_commit_sha": None, "mergeable": False})
    code, lines = PC.check(event(), REPO, BASE, SRC, gh, gh, [], sleep=lambda s: None)
    assert code == 3 and "conflicts" in text(lines)


# ---------------------------------------------------------------- the rollback exception

def test_a_person_rollback_approved_on_its_head_by_a_writer_passes():
    code, lines = run(downgraded(), **ROLLBACK)
    assert code == 0 and "intentional rollback" in lines[0], lines


def test_s7_a_rollback_below_beta5_may_drop_the_pin_check_caller():
    head = downgraded()
    head.pop(PCF)
    code, lines = run(head, **ROLLBACK)
    assert code == 0, lines
    assert run(head)[0] == 1


def test_s2_an_approval_of_an_older_commit_does_not_count():
    code, lines = run(downgraded(), labels=[G.PIN_ROLLBACK_LABEL], reviews=[approved("lead1", commit="1" * 40)],
                      roles={"lead1": "admin"})
    assert code == 1 and "approval of the head commit" in text(lines), lines
    # A later "changes requested" by the same person withdraws it.
    code, _ = run(downgraded(), labels=[G.PIN_ROLLBACK_LABEL],
                  reviews=[approved("lead1"), approved("lead1", state="CHANGES_REQUESTED")], roles={"lead1": "admin"})
    assert code == 1


def test_n1_the_author_and_triage_cannot_approve_their_own_rollback():
    ev = event(user="lead1")
    assert run(downgraded(), ev=ev, **ROLLBACK)[0] == 1
    assert run(downgraded(), labels=[G.PIN_ROLLBACK_LABEL], reviews=[approved("helper")], roles={"helper": "triage"})[0] == 1


def test_s3_the_label_is_read_live_not_from_label_history_or_the_payload():
    # Payload labels do not count; no issue events are read (a padded label history changes nothing).
    gh = gh_for(downgraded(), labels=[], reviews=[approved("lead1")], roles={"lead1": "admin"})
    code, lines = PC.check(event([G.PIN_ROLLBACK_LABEL]), REPO, BASE, SRC, gh, gh, [], sleep=lambda s: None)
    assert code == 1 and "no harness-pin-rollback label" in text(lines)
    assert not any("/events" in p for p in gh.paths)


def test_rollback_on_a_bot_or_agent_pull_request_is_refused():
    for user, utype in (("dependabot[bot]", "Bot"), ("harness-si[bot]", "Bot"), ("copilot-swe-agent", "User")):
        code, lines = run(downgraded(), ev=event(user=user, utype=utype), **ROLLBACK)
        assert code == 1 and "not a person" in text(lines), (user, lines)


def test_r1_a_bot_or_agent_with_write_access_approves_nothing(monkeypatch, tmp_path):
    # Recheck of #324 R1 (PoC recheck_88a6682): helper[bot] and an agent login with write made it pass.
    for who, utype, agents in (("helper[bot]", "Bot", []), ("helper", "Bot", []), ("copilot", "User", []),
                               ("claude", "User", ["claude"]),
                               ("ci-agent", "User", ["ci-agent"])):
        gh = gh_for(downgraded(), labels=[G.PIN_ROLLBACK_LABEL], reviews=[approved(who, utype=utype)], roles={who: "write"})
        code, lines = PC.check(event(), REPO, BASE, SRC, gh, gh, agents, sleep=lambda s: None)
        assert code == 1 and "not a bot or agent" in text(lines), (who, lines)
    # HARNESS_FULL_DRAFT_AUTHORS counts as agents too, through main().
    _main_env(monkeypatch, tmp_path, downgraded(), event(), labels=[G.PIN_ROLLBACK_LABEL],
              reviews=[approved("drafter")], roles={"drafter": "write"})
    assert PC.main() == 0
    monkeypatch.setenv("HARNESS_FULL_DRAFT_AUTHORS", "drafter")
    assert PC.main() == 1


def test_r2_r3_the_failure_says_a_person_re_runs_it_and_why_it_may_fail_after_an_upgrade():
    code, lines = run(downgraded())
    assert code == 1 and "a person re-runs this failed check" in text(lines) and "re-run it once" in text(lines)


def test_more_than_1000_reviews_fail_closed():
    reviews = [approved(f"u{i}", commit="1" * 40) for i in range(1000)]
    code, lines = run(downgraded(), labels=[G.PIN_ROLLBACK_LABEL], reviews=reviews, roles={})
    assert code == 1 and "more than 1,000 reviews" in text(lines)


def test_the_rollback_never_excuses_a_pin_that_is_no_release():
    head = callers(B5, "4.0.0-beta.5")
    head.update(callers("1" * 40, "4.0.0-beta.4", only="pr-gate.yml"))
    assert run(head, **ROLLBACK)[0] == 1


# ---------------------------------------------------------------- WF-01 and the caller

def test_wf01_accepts_the_pin_check_caller_under_pull_request_target_and_nothing_near_it():
    files = callers(B5, "4.0.0-beta.5")
    o = G.workflow_hardening(files, harness_source=SRC, channel="beta")
    assert not [f for f in o.findings if f.get("rule") in ("wf-pull-request-target", "wf-si-prt-split", "wf-pin-check-caller")], o.detail
    pc = yaml.safe_load(files[PCF])
    assert G._prt_accepted(PCF, pc, SRC)
    bad = yaml.safe_load(files[PCF])
    bad["jobs"]["extra"] = {"runs-on": "ubuntu-24.04", "steps": [{"run": "echo hi"}]}
    assert not G._prt_accepted("x.yml", bad, SRC)
    bad = yaml.safe_load(files[PCF])
    bad["jobs"]["harness"]["uses"] = f"{SRC}/.github/workflows/pr-gate.yml@{B5}"
    assert not G._prt_accepted("x.yml", bad, SRC)
    bad["jobs"]["harness"]["uses"] = f"{SRC}/.github/workflows/pin-check.yml@main"
    assert not G._prt_accepted("x.yml", bad, SRC)


def test_the_caller_template_runs_on_pull_request_target_only_with_the_rollback_events():
    tpl = yaml.safe_load((ROOT / "harness/templates/caller/pin-check.yml").read_text())
    on = tpl[True]
    assert set(on) == {"pull_request_target"}
    assert set(G.PIN_CHECK_TYPES) <= set(on["pull_request_target"]["types"])
    assert tpl["permissions"] == {} and tpl["jobs"]["harness"]["name"] == G.PIN_CHECK_JOB
    assert "contents: write" not in (ROOT / "harness/templates/caller/pin-check.yml").read_text()


def test_the_reusable_workflow_never_checks_out_and_names_the_required_check():
    src = (ROOT / ".github/workflows/pin-check.yml").read_text()
    wf = yaml.safe_load(src)
    assert set(wf[True]) == {"workflow_call"}
    job = wf["jobs"]["pin-check"]
    assert f"{G.PIN_CHECK_JOB} / {job['name']}" == NAME and NAME.lower() in G.PIN_CHECK_NAMES
    assert not any("actions/checkout" in str(s.get("uses", "")) for s in job["steps"])
    assert all(v in ("read",) for v in job["permissions"].values())
    assert sum(1 for ln in src.splitlines() if ln.startswith("  HARNESS_IMAGE:") and ln.endswith("# harness-image")) == 1


def test_wf01_wires_the_downgrade_rule_with_the_base_commit():
    src = (ROOT / "harness/lib/harnesslib/__main__.py").read_text()
    assert "guards.pin_downgrade_problems(files, base_files, source)" in src
    hints = (ROOT / "harness/config/fix-hints.yml").read_text()
    assert "wf-harness-downgrade" in hints and "wf-pin-check-caller" in hints


def test_install_callers_adds_the_pin_check_caller_by_default():
    assert "pin-check.yml" not in install.OPTIONAL
    assert "pin-check.yml" in G.HARNESS_WORKFLOWS


# ---------------------------------------------------------------- the entry point the workflow runs

def _main_env(monkeypatch, tmp_path, head, ev, **kw):
    import json
    home = tmp_path / "home"
    home.mkdir(exist_ok=True)
    (home / "SOURCE").write_text(SRC + "\n")
    (home / "templates" / "caller").mkdir(parents=True, exist_ok=True)   # the image's tree has the templates
    (home / "templates" / "caller" / "pr-gate.yml").write_text((ROOT / "harness/templates/caller/pr-gate.yml").read_text())
    import shutil   # the add-on's fragments and caller part, as in the lab's harness tree
    for sub in ("config/workflow-rules.d", "config/companion-calls.d", "templates/caller/parts"):
        shutil.copytree(ROOT / "harness" / sub, home / sub, dirs_exist_ok=True)
    evp = tmp_path / "event.json"
    evp.write_text(json.dumps(ev))
    summary = tmp_path / "summary.md"
    monkeypatch.setenv("HARNESS_HOME", str(home))
    monkeypatch.delenv("HARNESS_CENTRAL", raising=False)
    monkeypatch.setenv("GITHUB_EVENT_NAME", "pull_request_target")
    monkeypatch.setenv("GITHUB_EVENT_PATH", str(evp))
    monkeypatch.setenv("GITHUB_REPOSITORY", REPO)
    # Under pull_request_target GITHUB_SHA is the default branch's tip: the pins are compared with it.
    monkeypatch.setenv("GITHUB_SHA", BASE)
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    monkeypatch.setenv("HARNESS_AGENT_LOGINS", "")
    gh = gh_for(head, **kw)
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
    _main_env(monkeypatch, tmp_path, callers(B5, "4.0.0-beta.5"), event())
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
            if "/git/" in path:
                code, body = files(path.replace(f"/repos/{N.REPO}/", f"/repos/{REPO}/"))
                return code, body, None
            return super().__call__(path)
    gh = Gh(pulls=[N.pr(7, "h7", new_tip)], activity=[dict(N.update(new_tip), before=old_tip)],
            runs={"h7": [N.run(1, "h7", "pull_request")], new_tip: [N.run(2, new_tip, "push")]}, jobs={1: N.final()})
    o = GP.check(gh, N.REPO, N.NOW, source=SRC)
    assert o.status == "PASS" and "a harness pin moved back" in o.detail and "v4.0.0-beta.4" in o.detail, o.detail
    assert "moved back" not in GP.check(gh, N.REPO, N.NOW).detail          # no source (the harness repo): nothing read
    files.truncated = {new_tip}
    assert "pin warning: the workflows could not be read" in GP.check(gh, N.REPO, N.NOW, source=SRC).detail
    files.truncated = set()
    files.trees[new_tip] = callers(B10, "4.0.0-beta.10")
    assert "moved back" not in GP.check(gh, N.REPO, N.NOW, source=SRC).detail


def test_repo_baseline_creates_the_rollback_label_with_its_own_reason():
    import sys
    sys.path.insert(0, str(ROOT / "harness/github/repo-baseline"))
    from repobaseline import config as RB
    assert G.PIN_ROLLBACK_LABEL in {x["name"] for x in RB.HARNESS_LABELS}
    cfg = RB.parse_config({"labels": {"self_improve": False}}, "")
    assert G.PIN_ROLLBACK_LABEL in {x["name"] for x in cfg["labels"]["required"]}
    assert all(len(x["description"]) <= 100 for x in RB.HARNESS_LABELS)
    assert "an intentional harness rollback cannot be labelled" in (ROOT / "harness/github/repo-baseline/repobaseline/verify.py").read_text()


def test_the_pin_check_code_is_agent_locked():
    from harnesslib import agentpaths
    for path in ("harness/lib/harnesslib/pincheck.py", ".github/workflows/pin-check.yml",
                 "harness/templates/caller/pin-check.yml"):
        assert agentpaths.locked_by(path, harness_repo=True), path


# ---------------------------------------------------------------- 4.0.0-beta.5: companion_called (add-on part)

PART = ROOT / "harness/templates/caller/parts/addon-integrity.yml"


def test_companion_called_a_beta5_caller_without_the_part_fails_and_no_label_excuses_it():
    head = callers(B5, "4.0.0-beta.5")
    gate = head[".github/workflows/pr-gate.yml"]
    head[".github/workflows/pr-gate.yml"] = gate[:gate.index("\n  integrity:\n") + 1]   # the part's jobs are last
    code, lines = run(head)
    assert code == 1 and "companion_not_called" in text(lines), lines
    code, lines = run(head, ev=event(labels=[G.PIN_ROLLBACK_LABEL]), **ROLLBACK)
    assert code == 1 and "companion_not_called" in text(lines), lines


def test_companion_called_another_sha_for_the_companion_fails():
    head = callers(B5, "4.0.0-beta.5")
    gate = head[".github/workflows/pr-gate.yml"]
    head[".github/workflows/pr-gate.yml"] = gate.replace(f"addon-integrity.yml@{B5}", f"addon-integrity.yml@{B10}")
    assert head[".github/workflows/pr-gate.yml"] != gate
    code, lines = run(head)
    assert code == 1 and "companion_pin_differs" in text(lines), lines


def test_companion_called_an_edited_part_job_fails():
    head = callers(B5, "4.0.0-beta.5")
    gate = head[".github/workflows/pr-gate.yml"]
    head[".github/workflows/pr-gate.yml"] = gate.replace('[ "$RESULT" = "pass" ]', '[ "$RESULT" = "pass" ] || true;')
    assert head[".github/workflows/pr-gate.yml"] != gate
    code, lines = run(head)
    assert code == 1 and "companion_shape" in text(lines), lines


def test_companion_called_is_not_judged_before_its_first_release():
    head = callers(B4, "4.0.0-beta.4")
    gate = head[".github/workflows/pr-gate.yml"]
    head[".github/workflows/pr-gate.yml"] = gate[:gate.index("\n  integrity:\n") + 1]
    assert PC.companion_called(head, SRC, gh_for(head)) == []


def test_companion_called_checks_nothing_without_an_add_on():
    head = callers(B5, "4.0.0-beta.5")
    gate = head[".github/workflows/pr-gate.yml"]
    head[".github/workflows/pr-gate.yml"] = gate[:gate.index("\n  integrity:\n") + 1]
    assert PC.companion_called(head, SRC, gh_for(head), companions=()) == []


def test_companion_called_compares_with_the_part_of_the_pinned_release():
    head = callers(B5, "4.0.0-beta.5")
    gh = gh_for(head)
    assert PC.companion_called(head, SRC, gh) == []
    gh.templates[B5] = PART.read_text().replace("timeout-minutes: 5", "timeout-minutes: 99")
    assert [p for p in PC.companion_called(head, SRC, gh) if "companion_shape" in p]


def test_companion_called_part_unreadable_is_exit_3():
    head = callers(B5, "4.0.0-beta.5")
    gh = gh_for(head)
    gh.no_template.add(B5)
    code, lines = PC.check(event(), REPO, BASE, SRC, gh, gh, [], sleep=lambda s: None)
    assert code == 3 and "could not check" in text(lines), lines
