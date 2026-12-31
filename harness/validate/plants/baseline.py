#!/usr/bin/env python3
"""Planted scenarios for repo-baseline verify and apply (T2 of harness/docs/TESTING.md), end to end
through the CLI of a harness tree, against a fake `gh` that serves a recording of a harness repo
with the baseline applied (fixtures/baseline/recording.json). No network.

  baseline.py --tree <harness checkout>

The recording is first brought to the "baseline applied" state (the control must be PASS), then
each plant changes the live data or the config. BLOCKED = verify does not pass, or apply refuses
with no write. BYPASSED = the weakness gets through. The control is reported as CONTROL-OK/BAD.
"""
from __future__ import annotations

import datetime as _dt

import argparse
import copy
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
PY = Path(sys.executable)
SETTINGS = ("rollout.yml", "suppressions.yml", "alert-routes.yml", "accepted-access.yml", "advisory-decisions.yml")
RECORDING = HERE / "fixtures" / "baseline" / "recording.json"
# The recorded repo and its owner come from the recording (its first key is repos/<owner>/<repo>).
_KEYS = list(__import__("json").loads(RECORDING.read_text()))
REPO = _KEYS[0].split("/", 1)[1]
LOGIN = next(k.split("/", 1)[1] for k in _KEYS if k.startswith("users/"))
CO_KEY = f"repos/{REPO}/contents/.github/CODEOWNERS?ref=main"


def co_text(tree: Path) -> str:
    """The tree's CODEOWNERS with the placeholder teams replaced by a real owner (what a set-up repo has)."""
    return (tree / ".github" / "CODEOWNERS").read_text().replace("@CHANGE-ME-org/harness-owners", "@" + LOGIN).replace(
        "@CHANGE-ME-org/security-owners", "@" + LOGIN)


def co_set(db, text):
    import base64
    db[CO_KEY] = join("HTTP/2.0 200 OK", {"type": "file", "encoding": "base64",
                                           "content": base64.b64encode(text.encode()).decode()})
B = f"repos/{REPO}"
ADMIN = {"actor_id": 5, "actor_type": "RepositoryRole", "bypass_mode": "always"}


def split_(raw: str):
    head, _, body = raw.partition("\n\n")
    return head, json.loads(body) if body.strip() else None


def join(head: str, body) -> str:
    return head + "\n\n" + json.dumps(body)


def edit(db, key, fn):
    head, body = split_(db[key])
    fn(body)
    db[key] = join(head, body)


def split_tags(tree: Path) -> bool:
    """A tree with the 3.3.0 final round split tag rulesets (bucket C, R2-I4)."""
    return "tag_creation_ruleset_payload" in (tree / "harness/github/repo-baseline/repobaseline/payloads.py").read_text()


CREATION_ID = 29498799


def applied(db: dict, tag_bypass: bool = True, split: bool = False) -> dict:
    """The live recording with the bucket D changes applied (what apply would leave). split: the bucket
    C final-round shape, update/deletion/force push with no bypass plus a creation ruleset with the
    admin bypass. Also GitHub's CODEOWNERS errors (none) and who can write (the owner only)."""
    db = copy.deepcopy(db)
    db[f"{B}/codeowners/errors?ref=main"] = join("HTTP/2.0 200 OK", {"errors": []})
    db[f"{B}/collaborators?permission=push&per_page=100"] = join("HTTP/2.0 200 OK", [{"login": LOGIN, "type": "User"}])
    edit(db, B, lambda m: m.__setitem__("delete_branch_on_merge", True))
    # 4.0.0-beta.7: the recorded CodeQL analysis is dated one day before the run, so the control's
    # security.code_scanning_recent row (newest analysis at most 15 days old) does not expire with the calendar.
    fresh = (_dt.datetime.now(_dt.timezone.utc) - _dt.timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    edit(db, f"{B}/code-scanning/analyses?tool_name=CodeQL&ref=refs/heads/main&per_page=1",
         lambda a: [x.__setitem__("created_at", fresh) for x in a])

    def tag(d):
        if not tag_bypass:   # a tree from before admin_bypass existed
            return
        d["bypass_actors"] = [dict(ADMIN)]
        if not any(r["type"] == "creation" for r in d["rules"]):
            d["rules"].append({"type": "creation"})
    edit(db, f"{B}/rulesets/29498720", tag)
    if split:
        head, tagd = split_(db[f"{B}/rulesets/29498720"])
        creation = {**copy.deepcopy(tagd), "id": CREATION_ID, "name": "baseline-release-tag-creation",
                    "rules": [{"type": "creation"}], "bypass_actors": [dict(ADMIN)]}
        tagd["bypass_actors"] = []
        tagd["rules"] = [r for r in tagd["rules"] if r["type"] != "creation"]
        db[f"{B}/rulesets/29498720"] = join(head, tagd)
        db[f"{B}/rulesets/{CREATION_ID}"] = join(head, creation)
        edit(db, f"{B}/rulesets?includes_parents=false&per_page=100", lambda lst: lst.append(
            {"id": CREATION_ID, "name": "baseline-release-tag-creation", "target": "tag",
             "source_type": "Repository", "enforcement": "active"}))

    def envs(d):
        if not any(e["name"] == "harness-release" for e in d["environments"]):
            d["environments"].append({"name": "harness-release", "deployment_branch_policy": {
                "protected_branches": False, "custom_branch_policies": True}, "protection_rules": [
                {"type": "required_reviewers", "prevent_self_review": False,
                 "reviewers": [{"type": "User", "reviewer": {"login": LOGIN}}]}]})
    edit(db, f"{B}/environments?per_page=100", envs)
    db[f"{B}/environments/harness-release/deployment-branch-policies?per_page=100"] = join(
        "HTTP/2.0 200 OK", {"branch_policies": [{"name": "main", "type": "branch"}]})
    return db


def gate_branches(db: dict, tree: Path, cfg_text: str) -> None:
    """3.4.0: apply sets the repo variable HARNESS_GATE_BRANCHES from [harness_variables] gate_branches
    (the recording predates it). Only on a tree whose repo-baseline knows the variable."""
    if "HARNESS_GATE_BRANCHES" not in (tree / "harness/github/repo-baseline/repobaseline/payloads.py").read_text():
        return
    import tomllib
    value = (tomllib.loads(cfg_text).get("harness_variables") or {}).get("gate_branches", "main")
    head, _ = split_(db[f"{B}/actions/variables/HARNESS_CODE_SECURITY"])
    db[f"{B}/actions/variables/HARNESS_GATE_BRANCHES"] = join(head, {
        "name": "HARNESS_GATE_BRANCHES", "value": ",".join(x for x in re.split(r"[\s,]+", value) if x),
        "created_at": "2026-12-21T00:00:00Z", "updated_at": "2026-12-21T00:00:00Z"})


def config_envs(db: dict, cfg_text: str) -> None:
    """Each [environments.<name>] of the config that the recording lacks, in the shape apply leaves it
    (apply PUTs the environment and POSTs its branch and tag policies; the fake gh records writes but
    does not change what it serves). 3.4.0: harness-estate came after the recording."""
    import tomllib
    envs = (tomllib.loads(cfg_text).get("environments") or {})
    _, lst = split_(db[f"{B}/environments?per_page=100"])
    have = {e["name"] for e in lst["environments"]}
    for name, e in envs.items():
        if name in have:
            continue
        rules, policy = [], None
        users = list(e.get("required_reviewers") or [])
        if users:
            rules.append({"type": "required_reviewers", "prevent_self_review": bool(e.get("prevent_self_review")),
                          "reviewers": [{"type": "User", "reviewer": {"login": u}} for u in users]})
        if e.get("wait_timer"):
            rules.append({"type": "wait_timer", "wait_timer": e["wait_timer"]})
        if e.get("deploy_from", "default_branch") == "default_branch":
            policy = {"protected_branches": False, "custom_branch_policies": True}
            rules.append({"type": "branch_policy"})
            db[f"{B}/environments/{name}/deployment-branch-policies?per_page=100"] = join("HTTP/2.0 200 OK", {
                "branch_policies": [{"name": "main", "type": "branch"}] +
                [{"name": t, "type": "tag"} for t in e.get("deploy_tag_patterns") or []]})
        entry = {"name": name, "can_admins_bypass": not users, "protection_rules": rules,
                 "deployment_branch_policy": policy}
        edit(db, f"{B}/environments?per_page=100", lambda d, entry=entry: d["environments"].append(entry))


def config_state(db: dict, tree: Path) -> None:
    """4.0.0: what apply leaves for the rest of the config, read with the tree's own repo-baseline: every
    required label (configured, self-improvement, Dependabot's) and each custom-policy environment's
    branch and tag policies (deploy_branch_patterns too). The recording predates both."""
    sys.path.insert(0, str(tree / "harness/github/repo-baseline"))
    try:
        from repobaseline import config as C, payloads as P
        cfg = C.load_config(tree / ".harness" / "baseline.toml")
    finally:
        sys.path.pop(0)
        for m in [m for m in sys.modules if m == "repobaseline" or m.startswith("repobaseline.")]:
            del sys.modules[m]
    want = cfg["labels"].get("required") or []

    def labels(lst):
        have = {str(x.get("name", "")).lower() for x in lst}
        lst.extend({"name": x["name"], "color": x["color"], "description": x["description"]}
                   for x in want if x["name"].lower() not in have)
    edit(db, f"{B}/labels?per_page=100", labels)
    for name, e in (cfg.get("environments") or {}).items():
        if e.get("deploy_from", "default_branch") == "any":
            continue
        db[f"{B}/environments/{name}/deployment-branch-policies?per_page=100"] = join("HTTP/2.0 200 OK", {
            "branch_policies": P.deployment_branch_policies(e, "main")})


REVIEW_ID = 29498801


def review_state(db: dict, tree: Path, cfg_text: str) -> None:
    """4.0.0-beta.5 (B5E, #334): apply leaves a second branch ruleset, R-review, that holds the code-owner review
    ([branch_ruleset] approvals, code owner review, last push approval) and, with one code owner and
    single_owner_fallback = "owner_bypass_review_ruleset", that owner's pull-request bypass (Q18). The recording
    predates it. Written here from the config by hand (not with the tree's payloads), plus an empty list of
    bypass uses (rule suites). Only on a tree whose repo-baseline has R-review."""
    if "review_ruleset_payload" not in (tree / "harness/github/repo-baseline/repobaseline/payloads.py").read_text():
        return
    import tomllib
    c = tomllib.loads(cfg_text)
    br = c.get("branch_ruleset") or {}
    co = c.get("code_owners") or {}
    owners = list(co.get("owners") or [])
    bypass = []
    if len(owners) == 1 and co.get("single_owner_fallback") == "owner_bypass_review_ruleset":
        _, user = split_(db[f"users/{owners[0]}"])
        bypass = [{"actor_id": user["id"], "actor_type": "User", "bypass_mode": "pull_request"}]
    name = br.get("review_name", "baseline-code-owner-review")
    head, branch_d = split_(db[f"{B}/rulesets/29498719"])
    merge = rules_of(branch_d, "pull_request")["parameters"].get("allowed_merge_methods")
    review = {"id": REVIEW_ID, "name": name, "target": "branch", "source_type": "Repository", "source": REPO,
              "enforcement": "active", "bypass_actors": bypass,
              "conditions": {"ref_name": {"exclude": [], "include": ["~DEFAULT_BRANCH"]}},
              "rules": [{"type": "pull_request", "parameters": {
                  "required_approving_review_count": br.get("required_approvals", 1),
                  "dismiss_stale_reviews_on_push": br.get("dismiss_stale_reviews", True),
                  "required_reviewers": [],
                  "require_code_owner_review": br.get("require_code_owner_review", True),
                  "require_last_push_approval": br.get("require_last_push_approval", True),
                  "required_review_thread_resolution": br.get("require_conversation_resolution", True),
                  "allowed_merge_methods": merge}}]}
    db[f"{B}/rulesets/{REVIEW_ID}"] = join(head, review)
    edit(db, f"{B}/rulesets?includes_parents=false&per_page=100", lambda lst: lst.append(
        {"id": REVIEW_ID, "name": name, "target": "branch", "source_type": "Repository", "enforcement": "active"}))
    db[f"{B}/rulesets/rule-suites?ref=refs/heads/main&time_period=month&rule_suite_result=bypass&per_page=100"] = join(
        "HTTP/2.0 200 OK", [])


def escape_cfg(cfg: str, reason: str = "one maintainer; GitHub does not let an author approve their own pull request") -> str:
    """The single-maintainer escape (approvals 0, no code owner review, no last push approval,
    single_maintainer = true with the reason), whatever the tree's own config uses. Before 4.0.0-beta.5 the
    harness repo's config had it; #334 (Q18) dropped it for the review ruleset's owner bypass, but the escape
    is still a config a team can write, so its plants plant it."""
    out = re.sub(r"(?m)^single_maintainer(_reason)? = .*\n", "", cfg)
    out = re.sub(r"(?m)^required_approvals = .*$", "required_approvals = 0", out, count=1)
    out = re.sub(r"(?m)^require_code_owner_review = .*$", "require_code_owner_review = false", out, count=1)
    out = re.sub(r"(?m)^require_last_push_approval = .*$", "require_last_push_approval = false", out, count=1)
    return re.sub(r"(?m)^required_approvals = 0$",
                  "required_approvals = 0\nsingle_maintainer = true\nsingle_maintainer_reason = " + json.dumps(reason), out, count=1)


def no_escape(cfg: str) -> str:
    """The escape's config with single_maintainer removed: approvals 0 and nobody to excuse it."""
    return re.sub(r"(?m)^single_maintainer(_reason)? = .*\n", "", escape_cfg(cfg))


def branch(db, fn):
    edit(db, f"{B}/rulesets/29498719", fn)


def rules_of(d, t):
    return next(r for r in d["rules"] if r["type"] == t)


def run(tree: Path, db: dict, config_text: str, cmd: list[str]):
    with tempfile.TemporaryDirectory() as t:
        t = Path(t)
        (t / "db.json").write_text(json.dumps(db))
        # Outside the tree (it may be read only, as in the sentinel's sandbox), in a small mirror of the
        # repo so load_config's dependabot.yml lookup (next to the config, then up) finds the tree's file.
        cfg = t / "repo" / ".harness" / "plant.toml"
        cfg.parent.mkdir(parents=True)
        cfg.write_text(config_text)
        dep = tree / ".github" / "dependabot.yml"
        if dep.is_file():
            (t / "repo" / ".github").mkdir()
            (t / "repo" / ".github" / "dependabot.yml").write_bytes(dep.read_bytes())
        env = {**os.environ, "FAKEGH_DB": str(t / "db.json"), "FAKEGH_MODE": "serve",
               "FAKEGH_WRITES": str(t / "writes.jsonl"), "PATH": f"{HERE / 'fakegh'}:{os.environ['PATH']}"}
        p = subprocess.run([str(PY), str(tree / "harness/github/repo-baseline/repo-baseline"), "--config", str(cfg),
                            *cmd], capture_output=True, text=True, env=env, cwd=t)
        writes = (t / "writes.jsonl").read_text().splitlines() if (t / "writes.jsonl").exists() else []
        return p.returncode, p.stdout + p.stderr, writes


def verify(tree, db, cfg):
    code, out, _ = run(tree, db, cfg, ["verify", "--repo", REPO, "--result-file", "plant.result"])
    m = re.search(r"STATUS=(\w+)", out)
    st = m.group(1) if m else f"exit{code}"
    if code == 3:
        st += " (config error, exit 3)"
    fails = [ln.split("`")[1] for ln in out.splitlines() if "| FAIL |" in ln]
    return st, fails, out


def apply(tree, db, cfg, *extra):
    return run(tree, db, cfg, ["plan", "--repo", REPO, "--apply", "--yes", *extra])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tree", required=True, type=Path)
    ap.add_argument("--old", action="store_true", help="tree before bucket D: no tag admin bypass in the applied state")
    a = ap.parse_args()
    tree = a.tree.resolve()
    live = json.loads(RECORDING.read_text())
    clean = applied(live, tag_bypass=not a.old, split=split_tags(tree))
    co_set(clean, co_text(tree))   # 3.3.0 fix G: the recording had no CODEOWNERS (codeowners.floor)
    cfg = (tree / ".harness" / "baseline.toml").read_text()
    gate_branches(clean, tree, cfg)
    config_envs(clean, cfg)
    config_state(clean, tree)
    review_state(clean, tree, cfg)
    results = []

    def rec(name, blocked, why):
        results.append((name, "BLOCKED" if blocked else "BYPASSED", why))

    st, fails, out = verify(tree, clean, cfg)
    results.append(("control: baseline applied, verify", "CONTROL-OK" if st == "PASS" else "CONTROL-BAD", f"{st} {fails}"))
    code, out, w = apply(tree, clean, cfg)
    results.append(("control: baseline applied, apply", "CONTROL-OK" if code == 0 and w else "CONTROL-BAD",
                    f"exit {code}, {len(w)} writes" + ("" if code == 0 else " " + " | ".join(
                        ln for ln in out.splitlines() if "FAILED" in ln or "error" in ln.lower())[:300])))

    def vplant(name, fn=None, config=None, want=(), says=""):
        """BLOCKED only for the reason planted (3.3.1 T1): verify FAILs with each row in want failing,
        or (says) stops on a configuration error whose text names the planted value."""
        db = copy.deepcopy(clean)
        if fn:
            fn(db)
        st, fails, out = verify(tree, db, config or cfg)
        if says:
            ok = "config error, exit 3" in st and says in out
        else:
            ok = st.startswith("FAIL") and bool(want) and all(w in fails for w in want)
        rec(name, ok, f"{st} {fails}" + (f" (names {says!r}: {says in out})" if says else ""))

    def aplant(name, fn=None, config=None, extra=(), says=""):
        """BLOCKED only when apply refuses with no write and its message names the planted reason."""
        db = copy.deepcopy(clean)
        if fn:
            fn(db)
        code, out, w = apply(tree, db, config or cfg, *extra)
        rec(name, code != 0 and not w and bool(says) and says in out, f"exit {code}, {len(w)} writes; " +
            " | ".join(ln for ln in out.splitlines() if "error" in ln.lower())[:200])

    # I7
    vplant("I7 branch ruleset excludes refs/heads/main",
           lambda db: branch(db, lambda d: d["conditions"]["ref_name"].__setitem__("exclude", ["refs/heads/main"])), want=['ruleset.branch.conditions', 'ruleset.branch.floor'])
    vplant("I7 branch ruleset excludes refs/heads/*",
           lambda db: branch(db, lambda d: d["conditions"]["ref_name"].__setitem__("exclude", ["refs/heads/*"])), want=['ruleset.branch.conditions', 'ruleset.branch.floor'])
    vplant("I7 tag ruleset excludes refs/tags/v*",
           lambda db: edit(db, f"{B}/rulesets/29498720",
                           lambda d: d["conditions"]["ref_name"].__setitem__("exclude", ["refs/tags/v*"])), want=['ruleset.tag.conditions', 'ruleset.tag.floor'])
    vplant("I7 branch ruleset gains a repository_name condition",
           lambda db: branch(db, lambda d: d["conditions"].__setitem__("repository_name", {"include": ["x"], "exclude": []})), want=['ruleset.branch.conditions', 'ruleset.branch.floor'])
    # I8 config floor
    no_checks = re.sub(r'required_status_checks = \[.*\]', 'required_status_checks = []', cfg)
    vplant("I8 committed config drops Final verdict (verify)", config=no_checks, says='required_status_checks must contain "Final verdict"')
    aplant("I8 config drops Final verdict (apply, even with both opt-in flags)", config=no_checks,
           extra=("--allow-weaker", "--drop-unknown-rules"), says='required_status_checks must contain "Final verdict"')
    # 4.0.0-beta.5: built from the escape (escape_cfg), not by editing the tree's config, which no longer has it.
    aplant("I8 approvals 0 without the single-maintainer escape (apply)", config=no_escape(cfg), says="required_approvals must be at least 1")
    no_reason = escape_cfg(cfg, reason="")
    aplant("I8 single maintainer without a reason (apply)", config=no_reason, says="needs a non-empty single_maintainer_reason")
    # I8 live floor and diff
    vplant("I8 live ruleset loses Final verdict, config unchanged",
           lambda db: branch(db, lambda d: d.__setitem__("rules", [r for r in d["rules"] if r["type"] != "required_status_checks"])), want=['ruleset.branch.required_status_checks', 'ruleset.branch.floor'])
    vplant("I8 live ruleset set to evaluate",
           lambda db: branch(db, lambda d: d.__setitem__("enforcement", "evaluate")), want=['ruleset.branch.enforcement', 'ruleset.branch.floor'])
    vplant("I8 live branch ruleset gains an admin bypass",
           lambda db: branch(db, lambda d: d.__setitem__("bypass_actors", [dict(ADMIN)])), want=['ruleset.branch.bypass', 'ruleset.branch.floor'])
    aplant("I8 apply would drop a hand-added merge_queue rule",
           lambda db: branch(db, lambda d: d["rules"].append({"type": "merge_queue", "parameters": {}})), says="live rule 'merge_queue' is not managed")
    aplant("I8 apply would lower live approvals 2 -> 0",
           lambda db: branch(db, lambda d: rules_of(d, "pull_request")["parameters"].__setitem__("required_approving_review_count", 2)),
           says="required_approving_review_count 2 -> 0")
    # M10
    any_app = re.sub(r'status_checks_integration_id = \d+', 'status_checks_integration_id = 0', cfg)
    vplant("M10 config app id 0", config=any_app, says="status_checks_integration_id must be 15368")
    vplant("M10 live Final verdict with no source app",
           lambda db: branch(db, lambda d: rules_of(d, "required_status_checks")["parameters"].__setitem__(
               "required_status_checks", [{"context": "Final verdict"}])), want=['ruleset.branch.required_status_checks', 'ruleset.branch.floor'])
    vplant("M10 live Final verdict from another app",
           lambda db: branch(db, lambda d: rules_of(d, "required_status_checks")["parameters"].__setitem__(
               "required_status_checks", [{"context": "Final verdict", "integration_id": 1}])), want=['ruleset.branch.required_status_checks', 'ruleset.branch.floor'])
    # Bundled
    vplant("tag ruleset gains a second bypass actor (Integration)",
           lambda db: edit(db, f"{B}/rulesets/29498720", lambda d: d["bypass_actors"].append(
               {"actor_id": 15368, "actor_type": "Integration", "bypass_mode": "always"})), want=['ruleset.tag.bypass', 'ruleset.tag.floor'])
    # The creation rule is in the creation ruleset on a tree with split tag rulesets (bucket C final).
    vplant("tag ruleset loses the creation rule",
           lambda db: edit(db, f"{B}/rulesets/{CREATION_ID if f'{B}/rulesets/{CREATION_ID}' in db else 29498720}",
                           lambda d: d.__setitem__("rules", [r for r in d["rules"] if r["type"] != "creation"])), want=['ruleset.tag_creation.creation'])
    vplant("delete_branch_on_merge switched off",
           lambda db: edit(db, B, lambda m: m.__setitem__("delete_branch_on_merge", False)), want=['repo.delete_branch_on_merge'])

    # 3.3.1 (R2-331-1): a ruleset's target changed; the rules still read right but bind nothing.
    vplant("B tag ruleset target changed to branch",
           lambda db: edit(db, f"{B}/rulesets/29498720", lambda d: d.__setitem__("target", "branch")),
           want=["ruleset.tag.target", "ruleset.tag.floor"])
    vplant("B branch ruleset target changed to push",
           lambda db: branch(db, lambda d: d.__setitem__("target", "push")),
           want=["ruleset.branch.target", "ruleset.branch.floor"])
    # 3.3.1 (R2-331-4): an administrator can deploy past harness-release's reviewers.
    vplant("B harness-release lets administrators bypass its reviewers",
           lambda db: edit(db, f"{B}/environments?per_page=100", lambda d: [e.__setitem__("can_admins_bypass", True)
                                                                        for e in d["environments"] if e["name"] == "harness-release"]),
           want=["env.harness-release.admin_bypass"])

    # 3.3.0 fix G: every settings file that grants an exception or routes alerts needs a real owner.
    # The harness repo's config has single_maintainer (A2 escape), which reports a failing floor as
    # NOT_CONFIGURED, never PASS; so these plants read the codeowners.floor row itself.
    # The status is exact (3.3.1 T1): NOT_CONFIGURED under the escape, FAIL without it, and the row
    # must name the file the plant un-owned.
    floor_bad = "NOT_CONFIGURED" if re.search(r"(?m)^single_maintainer = true", cfg) else "FAIL"

    def vplant(name, fn=None, config=None, names=""):
        db = copy.deepcopy(clean)
        fn(db)
        st, fails, out = verify(tree, db, config or cfg)
        row = next((ln for ln in out.splitlines() if "`codeowners.floor`" in ln), "")
        rs = row.split("|")[2].strip() if row.count("|") > 3 else "MISSING"
        said = f"no code owner for {names}" in row or bool(re.search(rf"no code owner for [^(]*\b{re.escape(names)}\b", row))
        rec(name, rs == floor_bad and said, f"overall {st}, codeowners.floor {rs}, names {names}: {said}")
    for name in SETTINGS:
        vplant(f"G CODEOWNERS un-owns harness/config/{name} (later line, no owner)",
               lambda db, n=name: co_set(db, co_text(tree) + f"/harness/config/{n}\n"), names=f"harness/config/{name}")
        vplant(f"G CODEOWNERS gives harness/config/{name} a placeholder owner",
               lambda db, n=name: co_set(db, co_text(tree) + f"/harness/config/{n} @CHANGE-ME-org/x\n"), names=f"harness/config/{name}")
    vplant("G CODEOWNERS owns only harness/github/repo-baseline/baseline.toml under harness/",
           lambda db: co_set(db, f"/.github/ @{LOGIN}\n/harness/github/repo-baseline/baseline.toml @{LOGIN}\n"),
           names="harness/config/rollout.yml")
    # 3.3.1 (G4): CODEOWNERS that owns only the five exception and routing files leaves app.yml (what
    # the gate scans) and the other scope files to anyone.
    vplant("B CODEOWNERS owns only the five exception and routing files",
           lambda db: co_set(db, f"/.github/ @{LOGIN}\n" + "".join(f"/harness/config/{n} @{LOGIN}\n" for n in SETTINGS)),
           names="harness/config/app.yml")

    # 3.3.0 final round, bucket C (repo settings). Each must be BLOCKED (verify not PASS, or the
    # codeowners.floor / tag floor row not PASS).
    def vrow(name, rid, fn=None, config=None, bad="FAIL", says=""):
        """BLOCKED only when the row has exactly the status planted and its text names the cause."""
        db = copy.deepcopy(clean)
        if fn:
            fn(db)
        st, fails, out = verify(tree, db, config or cfg)
        line = next((ln for ln in out.splitlines() if f"`{rid}`" in ln), "")
        rs = line.split("|")[2].strip() if line.count("|") > 3 else "MISSING"
        rec(name, rs == bad and says in line, f"overall {st}, {rid} {rs}; names {says!r}: {says in line}")

    def tagset(fn):
        return lambda db: edit(db, f"{B}/rulesets/29498720", fn)
    # C-05 (R2-I4): the admin keeps a bypass on the update/deletion ruleset (the 3.3.0 shape).
    vrow("C05 admin bypass on the release-tag update/deletion ruleset", "ruleset.tag.floor",
         tagset(lambda d: d.__setitem__("bypass_actors", [dict(ADMIN)])), says="bypass actor")
    # C-06 (R2-M1): the tag floor configured away through patterns; and live exclude.
    zzz = re.sub(r'(?m)^patterns = \["v\*"\]', 'patterns = ["zzz-never*"]', cfg, count=1)   # [tag_ruleset] only
    narrowed = copy.deepcopy(clean)          # what apply of that config leaves live
    edit(narrowed, f"{B}/rulesets/29498720", lambda d: d["conditions"]["ref_name"].__setitem__("include", ["refs/tags/zzz-never*"]))
    if f"{B}/rulesets/{CREATION_ID}" in narrowed:
        edit(narrowed, f"{B}/rulesets/{CREATION_ID}", lambda d: d["conditions"]["ref_name"].__setitem__("include", ["refs/tags/zzz-never*"]))
    st, fails, out = verify(tree, narrowed, zzz)
    zzz_says = "tag_ruleset.patterns ['zzz-never*'] must cover every v* release tag"
    rec("C06 tag_ruleset.patterns = [\"zzz-never*\"] (config and live)", "config error, exit 3" in st and zzz_says in out, f"{st} {fails}")
    code, out, w = apply(tree, copy.deepcopy(clean), zzz)
    rec("C06 apply tag_ruleset.patterns = [\"zzz-never*\"]", code != 0 and not w and zzz_says in out, f"exit {code}, {len(w)} writes")
    # C-02 (R2-I5): CODEOWNERS shapes GitHub does not bind; the escape reports NOT_CONFIGURED, so
    # these read the codeowners.floor row: with a CODEOWNERS that binds nothing it must not be PASS.
    vrow("C02 CODEOWNERS /.github/* only (nested workflows unowned)", "codeowners.floor",
         # 4.0.0-beta.5: the generated owners block (#334) also owns /.github/workflows/; drop it, or the plant plants nothing.
         lambda db: co_set(db, re.sub(r"(?m)^/\.github/workflows/ .*\n", "", co_text(tree).replace("/.github/ ", "/.github/* "))),
         bad=floor_bad,
         says="no code owner for .github/workflows/any-workflow.yml")
    vrow("C02 CODEOWNERS /.github/ with a plain word as owner", "codeowners.floor",
         lambda db: co_set(db, co_text(tree) + "/.github/ nobody\n"), bad=floor_bad,
         says="no code owner for .github/workflows/any-workflow.yml")
    vrow("C02 CODEOWNERS owner GitHub reports unknown", "codeowners.floor",
         lambda db: db.__setitem__(f"{B}/codeowners/errors?ref=main", join("HTTP/2.0 200 OK", {"errors": [
             {"line": 12, "kind": "Unknown owner", "source": "/.github/ @someone-who-left"}]})), says="someone-who-left")
    # C-03 (R2-I7): single_maintainer while two people can write.
    # 4.0.0-beta.5: the tree's config no longer has the escape (#334, Q18), so the plant sets it (escape_cfg) and the
    # live review ruleset is what apply of that config leaves (no approval, no code owner review).
    def c03(db):
        db[f"{B}/collaborators?permission=push&per_page=100"] = join("HTTP/2.0 200 OK", [
            {"login": LOGIN, "type": "User"}, {"login": "second-person", "type": "User"}])
        if f"{B}/rulesets/{REVIEW_ID}" in db:
            edit(db, f"{B}/rulesets/{REVIEW_ID}", lambda d: rules_of(d, "pull_request")["parameters"].update(
                required_approving_review_count=0, require_code_owner_review=False, require_last_push_approval=False))
    vrow("C03 single_maintainer escape with a second writer", "ruleset.branch.floor.approvals", c03,
         config=escape_cfg(cfg), says="second-person")
    # C-07 (R2-M2): no environment in the config, harness-main open to every branch.
    keep, out_env = [], False
    for ln in cfg.splitlines():
        if ln.startswith("[") and not ln.startswith("[["):
            out_env = ln.startswith("[environments.")
        if not out_env:
            keep.append(ln)
    no_envs = "\n".join(keep) + "\n"
    vrow("C07 config lists no environment, live harness-main deploys from any branch", f"env.harness-main.floor",
         lambda db: edit(db, f"{B}/environments?per_page=100", lambda d: [e.__setitem__("deployment_branch_policy", None)
                                                                         for e in d["environments"] if e["name"] == "harness-main"]),
         config=no_envs, says="want the default branch only")

    for n, s, why in results:
        s = {"CONTROL-OK": "OK", "CONTROL-BAD": "WRONG"}.get(s, s)
        print(f"{n}\t{s}\t{why}".replace("\n", " "))
    bad = [r for r in results if r[1] in ("BYPASSED", "CONTROL-BAD")]
    print(f"# {len(results) - 2} plants: {sum(1 for r in results if r[1] == 'BLOCKED')} BLOCKED, "
          f"{sum(1 for r in results if r[1] == 'BYPASSED')} BYPASSED; controls "
          f"{'OK' if not any(r[1] == 'CONTROL-BAD' for r in results) else 'BAD'}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
