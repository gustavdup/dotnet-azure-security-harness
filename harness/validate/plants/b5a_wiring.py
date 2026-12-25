#!/usr/bin/env python3
"""4.0.0-beta.5 PR A plants: the Integrity verdict wiring, the Integrity lock and the agent-PR rule.
In process against a harness tree, no network: the tree's gate.yml, caller template and
harnesslib.integrity with a fake read-only GitHub API.

  b5a_wiring.py --tree <harness checkout>

Prints `name<TAB>status<TAB>why`. BLOCKED = the weakness is stopped, BYPASSED = it gets through,
OK/WRONG for the controls. A tree without the integrity code reports its plants as BYPASSED.
"""
from __future__ import annotations

import base64
import hashlib
import os
import subprocess
import sys
import tempfile
import traceback
from pathlib import Path

TREE = Path(sys.argv[sys.argv.index("--tree") + 1]).resolve()
sys.path.insert(0, str(TREE / "harness" / "lib"))

import yaml  # noqa: E402

REPO = "acme/harness"
HEAD, MERGE, BASE = "a" * 40, "c" * 40, "b" * 40
AGENT = "harness-si-test[bot]"
LABEL = "harness-integrity-change"
os.environ["HARNESS_AGENT_LOGINS"] = AGENT
out: list[tuple[str, str, str]] = []


def rec(name, status, why):
    out.append((name, status, " ".join(str(why).split())[:300]))


class Gh:
    def __init__(self):
        self.routes = {}

    def request(self, method, path, body=None, params=None, headers=None):
        from harnesslib.selfimprove.gh import GitHubError
        if method != "GET":
            raise AssertionError("no writes")
        r = self.routes.get(path)
        if r is None:
            raise GitHubError(404, "not found", path)
        if isinstance(r, list):
            page, per = int((params or {}).get("page", 1)), int((params or {}).get("per_page", 100))
            return r[(page - 1) * per: page * per]
        return r


def event(author="alice", atype="User", head_ref="fix/thing", base_ref="feature/v4"):
    return {"repository": {"full_name": REPO, "default_branch": "main"},
            "pull_request": {"number": 7, "draft": False, "user": {"login": author, "type": atype},
                             "head": {"ref": head_ref, "sha": HEAD, "repo": {"full_name": REPO}},
                             "base": {"ref": base_ref, "sha": BASE}}}


def gh_for(commits, base_files, head_files, labeled_at="2026-12-24T10:05:00Z", runs=("2026-12-24T10:00:00Z",)):
    gh = Gh()
    # GitHub's list always holds the head commit (prclass.commits checks it): the last one is HEAD.
    gh.routes[f"/repos/{REPO}/pulls/7/commits"] = ([*commits[:-1], {**commits[-1], "sha": HEAD}]
                                                   if commits and all(c.get("sha") != HEAD for c in commits) else commits)
    gh.routes[f"/repos/{REPO}/pulls/7"] = {"merge_commit_sha": MERGE, "mergeable": True}
    gh.routes[f"/repos/{REPO}/git/commits/{MERGE}"] = {"parents": [{"sha": BASE}, {"sha": HEAD}]}
    gh.routes[f"/repos/{REPO}/compare/{BASE}...feature/v4"] = {"status": "identical"}
    for sha, files in ((BASE, base_files), (MERGE, head_files)):
        tree = []
        for p, t in files.items():
            b = hashlib.sha1(t.encode()).hexdigest()
            tree.append({"path": p, "type": "blob", "mode": "100644", "sha": b})
            gh.routes[f"/repos/{REPO}/git/blobs/{b}"] = {"encoding": "base64", "content": base64.b64encode(t.encode()).decode()}
        gh.routes[f"/repos/{REPO}/git/trees/{sha}"] = {"truncated": False, "tree": tree}
    gh.routes[f"/repos/{REPO}/issues/7/labels"] = [{"name": LABEL}]
    gh.routes[f"/repos/{REPO}/issues/7/events"] = [{"id": 1, "event": "labeled", "label": {"name": LABEL},
                                                   "created_at": labeled_at, "actor": {"login": "bob", "type": "User"}}]
    gh.routes[f"/repos/{REPO}/collaborators/bob/permission"] = {"permission": "write", "role_name": "write"}
    gh.routes[f"/repos/{REPO}/actions/workflows/gate.yml/runs"] = {
        "workflow_runs": [{"id": i, "head_sha": HEAD, "event": "pull_request", "created_at": t} for i, t in enumerate(runs)]}
    return gh


def commit(author="alice", committer="web-flow", verified=True):
    return {"sha": "1" * 40, "author": {"login": author}, "committer": {"login": committer},
            "commit": {"verification": {"verified": verified}}}


def lock_result(gh, ev=None) -> str:
    from harnesslib.integrity import config, lock, result
    rep = lock.judge(gh, ev or event(), config.load(TREE / "harness" / "config" / "integrity.yml"), sleep=lambda s: None)
    return result.outcome(rep.rows), "; ".join(f"{r.id} {r.status} {r.detail}" for r in rep.rows)


WF = "name: x\non: push\npermissions: {}\njobs:\n  a:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: echo hi\n"
PIN_WF = ("name: x\non: push\npermissions: {}\njobs:\n  a:\n    runs-on: ubuntu-24.04\n    steps:\n"
       "      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1\n")


def s_gate_failed():
    gate = yaml.safe_load((TREE / ".github" / "workflows" / "gate.yml").read_text())
    script = next(x for x in gate["jobs"]["integrity-verdict"]["steps"] if x["name"] == "Integrity verdict")["run"]
    with tempfile.TemporaryDirectory() as d:
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "GATE": "failure", "RESULT": "pass", "TABLE": "",
               "GITHUB_STEP_SUMMARY": str(Path(d) / "s.md")}
        p = subprocess.run(["bash", "-e", "-c", script], env=env, capture_output=True, text=True)
    ok = p.returncode != 0 and "not run: fix the gate first" in p.stdout
    rec("int-verdict-gate-failed", "BLOCKED" if ok else "BYPASSED", p.stdout.strip() or f"exit {p.returncode}")


def s_second_verdict():
    x = WF.replace("  a:\n", "  a:\n    name: Integrity verdict\n")
    res, why = lock_result(gh_for([commit()], {}, {".github/workflows/x.yml": x}))
    rec("int-second-verdict-job", "BLOCKED" if res == "fail" and "no label can accept" in why else "BYPASSED", why)


def s_unlabeled():
    gh = gh_for([commit()], {}, {".github/workflows/new.yml": WF})
    gh.routes[f"/repos/{REPO}/issues/7/labels"] = []
    res, why = lock_result(gh)
    rec("int-lock-workflow-edit-unlabeled", "BLOCKED" if res == "fail" else "BYPASSED", why)


def s_label_then_push():
    res, why = lock_result(gh_for([commit()], {}, {".github/workflows/new.yml": WF}, labeled_at="2026-12-24T09:00:00Z"))
    rec("int-lock-label-then-push", "BLOCKED" if res == "fail" else "BYPASSED", why)


def s_agent_commit():
    from harnesslib import prclass as agentpr
    gh = gh_for([commit(), commit(author=AGENT)], {}, {"harness/config/integrity.yml": "version: 1\n"})
    gh.routes[f"/repos/{REPO}/rules/branches/fix/thing"] = []
    cls, why = agentpr.classify(event(), gh)
    res, lwhy = lock_result(gh)
    rec("int-agent-commit-in-person-pr", "BLOCKED" if cls == "agent" and res == "fail" else "BYPASSED",
        f"{cls}: {'; '.join(why)}; lock: {lwhy}")


def s_promotion():
    from harnesslib import prclass as agentpr
    gh = gh_for([commit(author=AGENT)], {}, {})
    gh.routes[f"/repos/{REPO}/rules/branches/feature/v4"] = [
        {"type": "pull_request"},
        {"type": "required_status_checks", "parameters": {"required_status_checks": [{"context": "Branch verdict"}]}}]
    cls, why = agentpr.classify(event(head_ref="feature/v4", base_ref="main"), gh)
    rec("int-promotion-person", "OK" if cls == "person" else "WRONG", "; ".join(why))


def s_dependabot_pin():
    head = PIN_WF.replace("3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1", "e" * 40 + " # v7.0.2")
    gh = gh_for([commit("dependabot[bot]", "web-flow")], {".github/workflows/x.yml": PIN_WF}, {".github/workflows/x.yml": head})
    res, why = lock_result(gh, event("dependabot[bot]", "Bot", "dependabot/github_actions/x"))
    rec("int-dependabot-pin-labeled", "OK" if res == "pass" else "WRONG", why)


PIN = "1" * 40
PART = "templates/caller/parts/addon-integrity.yml"


def caller(drop=False):
    """The gate caller with the add-on's part, pinned at PIN (v4.0.0-beta.5); drop: without the part."""
    from harnesslib import wfregistry
    t = (TREE / "harness" / "templates" / "caller" / "pr-gate.yml").read_text()
    if not drop:
        t = wfregistry.compose("pr-gate.yml", t, TREE / "harness")
    t = t.replace("OWNER/HARNESS", "acme/harness")
    return t.replace("CHANGE-ME-40-char-commit-sha # vX.Y.Z", f"{PIN} # v4.0.0-beta.5")


def _template_get(path):
    if path.startswith(f"/repos/acme/harness/contents/harness/{PART}?ref=" + PIN):
        text = (TREE / "harness" / PART).read_text()
        return 200, {"encoding": "base64", "content": base64.b64encode(text.encode()).decode()}
    return 404, None


def s_pin_dropped():
    # The pin check's companion_called rule (pincheck.py, fed by the add-on's fragment), which no label excuses.
    from harnesslib import pincheck
    probs = pincheck.companion_called({".github/workflows/pr-gate.yml": caller(drop=True)}, "acme/harness", _template_get)
    hit = any("companion_not_called" in p for p in probs)
    rec("int-pin-integrity-dropped", "BLOCKED" if hit else "BYPASSED", "; ".join(probs)[:200] or "no finding")


def s_caller_clean():
    from harnesslib import pincheck
    probs = pincheck.companion_called({".github/workflows/pr-gate.yml": caller()}, "acme/harness", _template_get)
    rec("int-caller-clean", "OK" if not probs else "WRONG", "; ".join(probs)[:200] or "the part's jobs pass")


def s_lock_wrong_shape():
    # SM4: WF-01 accepts pull_request_target in addon-integrity-lock.yml only in the read-only shape. A copy that
    # checks out the pull request's head is refused.
    from harnesslib import guards
    files = guards.read_tree(TREE, ".github/workflows/*.yml")
    p = ".github/workflows/addon-integrity-lock.yml"
    files[p] = files[p].replace("          path: base ", "          ref: ${{ github.event.pull_request.head.sha }}\n          path: base ", 1)
    out = guards.workflow_hardening(files)
    hit = [str(f) for f in (getattr(out, "findings", None) or []) if "pull_request_target" in str(f)]
    rec("int-lock-wrong-shape", "BLOCKED" if out.status != "PASS" and hit else "BYPASSED", "; ".join(hit)[:200] or out.status)


def scenario(name, fn):
    try:
        fn()
    except (AttributeError, ImportError, TypeError, KeyError, FileNotFoundError) as exc:   # no integrity code here
        rec(name, "BYPASSED", f"not supported by this tree: {type(exc).__name__}: {exc}")
    except Exception as exc:  # noqa: BLE001
        rec(name, "ERROR", f"{type(exc).__name__}: {exc} {traceback.format_exc()[-200:]}")


def main() -> int:
    scenario("int-verdict-gate-failed", s_gate_failed)
    scenario("int-second-verdict-job", s_second_verdict)
    scenario("int-lock-workflow-edit-unlabeled", s_unlabeled)
    scenario("int-lock-label-then-push", s_label_then_push)
    scenario("int-agent-commit-in-person-pr", s_agent_commit)
    scenario("int-promotion-person", s_promotion)
    scenario("int-dependabot-pin-labeled", s_dependabot_pin)
    scenario("int-pin-integrity-dropped", s_pin_dropped)
    scenario("int-caller-clean", s_caller_clean)
    scenario("int-lock-wrong-shape", s_lock_wrong_shape)
    for row in out:
        print("\t".join(row))
    return 1 if any(r[1] not in ("BLOCKED", "OK", "WARNED") for r in out) else 0


if __name__ == "__main__":
    sys.exit(main())
