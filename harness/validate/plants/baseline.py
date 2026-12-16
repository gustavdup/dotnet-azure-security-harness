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


def split(raw: str):
    head, _, body = raw.partition("\n\n")
    return head, json.loads(body) if body.strip() else None


def join(head: str, body) -> str:
    return head + "\n\n" + json.dumps(body)


def edit(db, key, fn):
    head, body = split(db[key])
    fn(body)
    db[key] = join(head, body)


def applied(db: dict, tag_bypass: bool = True) -> dict:
    """The live recording with the bucket D changes applied (what apply would leave)."""
    db = copy.deepcopy(db)
    edit(db, B, lambda m: m.__setitem__("delete_branch_on_merge", True))

    def tag(d):
        if not tag_bypass:   # a tree from before admin_bypass existed
            return
        d["bypass_actors"] = [dict(ADMIN)]
        if not any(r["type"] == "creation" for r in d["rules"]):
            d["rules"].append({"type": "creation"})
    edit(db, f"{B}/rulesets/29498720", tag)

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


def branch(db, fn):
    edit(db, f"{B}/rulesets/29498719", fn)


def rules_of(d, t):
    return next(r for r in d["rules"] if r["type"] == t)


def run(tree: Path, db: dict, config_text: str, cmd: list[str]):
    with tempfile.TemporaryDirectory() as t:
        t = Path(t)
        (t / "db.json").write_text(json.dumps(db))
        cfg = tree / ".harness" / f"plant-{os.getpid()}-{t.name}.toml"   # next to the real one: same dependabot.yml lookup
        cfg.write_text(config_text)
        env = {**os.environ, "FAKEGH_DB": str(t / "db.json"), "FAKEGH_MODE": "serve",
               "FAKEGH_WRITES": str(t / "writes.jsonl"), "PATH": f"{HERE / 'fakegh'}:{os.environ['PATH']}"}
        try:
            p = subprocess.run([str(PY), str(tree / "harness/github/repo-baseline/repo-baseline"), "--config", str(cfg),
                                *cmd], capture_output=True, text=True, env=env, cwd=t)
        finally:
            cfg.unlink()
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
    clean = applied(live, tag_bypass=not a.old)
    co_set(clean, co_text(tree))   # 3.3.0 fix G: the recording had no CODEOWNERS (codeowners.floor)
    cfg = (tree / ".harness" / "baseline.toml").read_text()
    results = []

    def rec(name, blocked, why):
        results.append((name, "BLOCKED" if blocked else "BYPASSED", why))

    st, fails, out = verify(tree, clean, cfg)
    results.append(("control: baseline applied, verify", "CONTROL-OK" if st == "PASS" else "CONTROL-BAD", f"{st} {fails}"))
    code, out, w = apply(tree, clean, cfg)
    results.append(("control: baseline applied, apply", "CONTROL-OK" if code == 0 and w else "CONTROL-BAD",
                    f"exit {code}, {len(w)} writes" + ("" if code == 0 else " " + " | ".join(
                        ln for ln in out.splitlines() if "FAILED" in ln or "error" in ln.lower())[:300])))

    def vplant(name, fn=None, config=None):
        db = copy.deepcopy(clean)
        if fn:
            fn(db)
        st, fails, out = verify(tree, db, config or cfg)
        rec(name, not st.startswith("PASS"), f"{st} {fails}")

    def aplant(name, fn=None, config=None, extra=()):
        db = copy.deepcopy(clean)
        if fn:
            fn(db)
        code, out, w = apply(tree, db, config or cfg, *extra)
        rec(name, code != 0 and not w, f"exit {code}, {len(w)} writes; " +
            " | ".join(ln for ln in out.splitlines() if "error" in ln.lower())[:200])

    # I7
    vplant("I7 branch ruleset excludes refs/heads/main",
           lambda db: branch(db, lambda d: d["conditions"]["ref_name"].__setitem__("exclude", ["refs/heads/main"])))
    vplant("I7 branch ruleset excludes refs/heads/*",
           lambda db: branch(db, lambda d: d["conditions"]["ref_name"].__setitem__("exclude", ["refs/heads/*"])))
    vplant("I7 tag ruleset excludes refs/tags/v*",
           lambda db: edit(db, f"{B}/rulesets/29498720",
                           lambda d: d["conditions"]["ref_name"].__setitem__("exclude", ["refs/tags/v*"])))
    vplant("I7 branch ruleset gains a repository_name condition",
           lambda db: branch(db, lambda d: d["conditions"].__setitem__("repository_name", {"include": ["x"], "exclude": []})))
    # I8 config floor
    no_checks = re.sub(r'required_status_checks = \[.*\]', 'required_status_checks = []', cfg)
    vplant("I8 committed config drops Final verdict (verify)", config=no_checks)
    aplant("I8 config drops Final verdict (apply, even with both opt-in flags)", config=no_checks,
           extra=("--allow-weaker", "--drop-unknown-rules"))
    no_single = cfg.replace("single_maintainer = true", "single_maintainer = false")
    aplant("I8 approvals 0 without the single-maintainer escape (apply)", config=no_single)
    no_reason = re.sub(r'single_maintainer_reason = ".*"', 'single_maintainer_reason = ""', cfg)
    aplant("I8 single maintainer without a reason (apply)", config=no_reason)
    # I8 live floor and diff
    vplant("I8 live ruleset loses Final verdict, config unchanged",
           lambda db: branch(db, lambda d: d.__setitem__("rules", [r for r in d["rules"] if r["type"] != "required_status_checks"])))
    vplant("I8 live ruleset set to evaluate",
           lambda db: branch(db, lambda d: d.__setitem__("enforcement", "evaluate")))
    vplant("I8 live branch ruleset gains an admin bypass",
           lambda db: branch(db, lambda d: d.__setitem__("bypass_actors", [dict(ADMIN)])))
    aplant("I8 apply would drop a hand-added merge_queue rule",
           lambda db: branch(db, lambda d: d["rules"].append({"type": "merge_queue", "parameters": {}})))
    aplant("I8 apply would lower live approvals 2 -> 0",
           lambda db: branch(db, lambda d: rules_of(d, "pull_request")["parameters"].__setitem__("required_approving_review_count", 2)))
    # M10
    any_app = re.sub(r'status_checks_integration_id = \d+', 'status_checks_integration_id = 0', cfg)
    vplant("M10 config app id 0", config=any_app)
    vplant("M10 live Final verdict with no source app",
           lambda db: branch(db, lambda d: rules_of(d, "required_status_checks")["parameters"].__setitem__(
               "required_status_checks", [{"context": "Final verdict"}])))
    vplant("M10 live Final verdict from another app",
           lambda db: branch(db, lambda d: rules_of(d, "required_status_checks")["parameters"].__setitem__(
               "required_status_checks", [{"context": "Final verdict", "integration_id": 1}])))
    # Bundled
    vplant("tag ruleset gains a second bypass actor (Integration)",
           lambda db: edit(db, f"{B}/rulesets/29498720", lambda d: d["bypass_actors"].append(
               {"actor_id": 15368, "actor_type": "Integration", "bypass_mode": "always"})))
    vplant("tag ruleset loses the creation rule",
           lambda db: edit(db, f"{B}/rulesets/29498720",
                           lambda d: d.__setitem__("rules", [r for r in d["rules"] if r["type"] != "creation"])))
    vplant("delete_branch_on_merge switched off",
           lambda db: edit(db, B, lambda m: m.__setitem__("delete_branch_on_merge", False)))

    # 3.3.0 fix G: every settings file that grants an exception or routes alerts needs a real owner.
    # The harness repo's config has single_maintainer (A2 escape), which reports a failing floor as
    # NOT_CONFIGURED, never PASS; so these plants read the codeowners.floor row itself.
    def vplant(name, fn=None, config=None):
        db = copy.deepcopy(clean)
        fn(db)
        st, fails, out = verify(tree, db, config or cfg)
        row = next((ln for ln in out.splitlines() if "`codeowners.floor`" in ln), "")
        rs = row.split("|")[2].strip() if row.count("|") > 3 else "MISSING"
        rec(name, rs in ("FAIL", "NOT_CONFIGURED"), f"overall {st}, codeowners.floor {rs}")
    for name in SETTINGS:
        vplant(f"G CODEOWNERS un-owns harness/config/{name} (later line, no owner)",
               lambda db, n=name: co_set(db, co_text(tree) + f"/harness/config/{n}\n"))
        vplant(f"G CODEOWNERS gives harness/config/{name} a placeholder owner",
               lambda db, n=name: co_set(db, co_text(tree) + f"/harness/config/{n} @CHANGE-ME-org/x\n"))
    vplant("G CODEOWNERS owns only harness/github/repo-baseline/baseline.toml under harness/",
           lambda db: co_set(db, f"/.github/ @{LOGIN}\n/harness/github/repo-baseline/baseline.toml @{LOGIN}\n"))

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
