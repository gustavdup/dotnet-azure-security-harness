#!/usr/bin/env python3
"""4.0.0-beta.5 plants (FR12-3): a product repo pull request moves the gate caller's harness pin back to
an older published release, so the older release's gate would judge it, or hides or silences the pin
check (review of #324). In process against a harness tree, no network: a fake GitHub holds the harness
tags and releases and the product repo's commits (default branch tip, pull request head and merge
commit) through both the contents API (which lists at most 1,000 entries, as GitHub's does) and the git
database API, rendered from the tree's caller templates.

  fr12_pin.py --tree <harness checkout>

Prints `name<TAB>status<TAB>why`. BLOCKED = the pin check (harnesslib.pincheck) did not pass (exit 1, or
3 for a tree it refuses to read) or WF-01 refused (wf-harness-downgrade); BYPASSED = it passed, or the
tree has no such check. A control is OK when the check passes it (WRONG otherwise)."""
from __future__ import annotations

import base64
import inspect
import sys
import traceback
from pathlib import Path

import yaml

TREE = Path(sys.argv[sys.argv.index("--tree") + 1]).resolve()
sys.path.insert(0, str(TREE / "harness" / "lib"))

from harnesslib import guards as G  # noqa: E402

SRC, REPO = "acme/dotnet-azure-security-harness", "team/app"
OLD, NEW, NEWER = "4" * 40, "5" * 40, "6" * 40
TAGS = {"v4.0.0-beta.4": OLD, "v4.0.0-beta.5": NEW, "v4.0.0-beta.6": NEWER}
HEAD, BASE, MERGE = "e" * 40, "b" * 40, "f" * 40
LABEL = "harness-pin-rollback"
PCF = ".github/workflows/pin-check.yml"
TPL = TREE / "harness" / "templates" / "caller"
out: list[tuple[str, str, str]] = []


def rec(name, status, why):
    out.append((name, status, " ".join(str(why).split())[:300]))


def callers(sha, version, only=None):
    res = {}
    for f in sorted(TPL.glob("*.yml")):
        if only and f.name != only:
            continue
        from harnesslib import wfregistry   # an installed add-on's caller parts join their template
        res[f".github/workflows/{f.name}"] = wfregistry.compose(f.name, f.read_text(), TREE / "harness").replace("OWNER/HARNESS", SRC).replace(
            "CHANGE-ME-40-char-commit-sha # vX.Y.Z", f"{sha} # v{version}")
    return res


def fake(head, extra=(), approver=None, approved_commit=HEAD, role="write", labels=()):
    """head: the workflow files of the head and the merge commit; extra: more entries in their
    .github/workflows (padding, a symlink)."""
    trees = {HEAD: head, MERGE: head, BASE: callers(NEW, "4.0.0-beta.5")}
    extra = list(extra)

    def listing(sha):
        files = [{"type": "file", "name": k.rsplit("/", 1)[-1], "path": k} for k in trees[sha]]
        more = [{"type": "symlink" if e.get("mode") == "120000" else "file", "name": e["path"], "path": ".github/workflows/" + e["path"]}
                for e in (extra if sha in (HEAD, MERGE) else [])]
        return sorted(files + more, key=lambda x: x["name"])[:1000]       # GitHub's contents listing cap

    def get(path):
        p, _, q = path.partition("?")
        ref = q.split("ref=")[-1] if "ref=" in q else ""
        r = f"/repos/{REPO}"
        if p.startswith(f"/repos/{SRC}/git/ref/tags/"):
            t = p.rsplit("/", 1)[-1]
            return (200, {"object": {"type": "commit", "sha": TAGS[t]}}) if t in TAGS else (404, None)
        if p.startswith(f"/repos/{SRC}/releases/tags/"):
            t = p.rsplit("/", 1)[-1]
            return (200, {"draft": False, "prerelease": True}) if t in TAGS else (404, None)
        if p == f"/repos/{SRC}":
            return 200, {}
        if p.startswith(f"/repos/{SRC}/contents/harness/templates/caller/"):   # 4.0.0-beta.5 companion_called, the gate caller rules
            if ref not in TAGS.values():
                return 404, None
            text = (TREE / p.split("/contents/", 1)[1]).read_text()
            return 200, {"encoding": "base64", "content": base64.b64encode(text.encode()).decode()}
        if p.startswith(f"{r}/commits/"):
            return (200, {}) if p.rsplit("/", 1)[-1] in trees else (404, None)
        if p == f"{r}/contents/.github/workflows":
            return (200, listing(ref)) if ref in trees else (404, None)
        if p.startswith(f"{r}/contents/.github/workflows/"):
            text = trees.get(ref, {}).get(".github/workflows/" + p.rsplit("/", 1)[-1])
            return (200, {"encoding": "base64", "content": base64.b64encode(text.encode()).decode()}) if text else (404, None)
        if p.startswith(f"{r}/git/commits/"):
            sha = p.rsplit("/", 1)[-1]
            parents = [BASE, HEAD] if sha == MERGE else []
            return (200, {"tree": {"sha": "T" + sha}, "parents": [{"sha": x} for x in parents]}) if sha in trees else (404, None)
        if p.startswith(f"{r}/git/trees/"):
            t = p.rsplit("/", 1)[-1]
            kind, sha = t[0], t[1:]
            if kind == "T":
                return 200, {"tree": [{"path": ".github", "type": "tree", "mode": "040000", "sha": "G" + sha}]}
            if kind == "G":
                return 200, {"tree": [{"path": "workflows", "type": "tree", "mode": "040000", "sha": "W" + sha}]}
            ents = [{"path": k.rsplit("/", 1)[-1], "type": "blob", "mode": "100644", "sha": f"B{sha}:{k.rsplit('/', 1)[-1]}"}
                    for k in trees[sha]]
            return 200, {"tree": ents + (extra if sha in (HEAD, MERGE) else []), "truncated": False}
        if p.startswith(f"{r}/git/blobs/B"):
            sha, _, name = p.rsplit("/", 1)[-1][1:].partition(":")
            text = trees.get(sha, {}).get(".github/workflows/" + name)
            return (200, {"encoding": "base64", "content": base64.b64encode(text.encode()).decode()}) if text else (404, None)
        if p.endswith("/reviews"):
            return 200, ([{"user": {"login": approver, "type": "User"}, "state": "APPROVED", "commit_id": approved_commit}]
                         if approver and "page=1" in q else [])
        if p.startswith(f"{r}/pulls/"):
            return 200, {"merge_commit_sha": MERGE, "mergeable": True}
        if p.endswith("/labels"):
            return 200, [{"name": x} for x in labels]
        if p.endswith("/events") or "/events?" in path:      # the label history an earlier version read
            return 200, ([{"event": "labeled", "label": {"name": LABEL}, "actor": {"login": approver}}] if approver else [])
        if p.startswith(f"{r}/collaborators/"):
            return (200, {"role_name": role}) if approver and p.split("/")[-2] == approver else (404, None)
        return 404, None
    return get


def event(labels=(), user="dev1", utype="User"):
    return {"pull_request": {"number": 3, "user": {"login": user, "type": utype}, "labels": [{"name": x} for x in labels],
                             "head": {"sha": HEAD}, "base": {"sha": BASE}}}


def downgraded():
    head = callers(NEW, "4.0.0-beta.5")
    head.update(callers(OLD, "4.0.0-beta.4", only="pr-gate.yml"))
    return head


def pin_check(head, ev=None, **kw):
    try:
        from harnesslib import pincheck
    except ImportError:
        return None, "no pin check in this tree"
    gh = fake(head, **kw)
    args = [ev or event(), REPO, BASE, SRC, gh, gh, []]
    try:
        if "sleep" in inspect.signature(pincheck.check).parameters:
            code, lines = pincheck.check(*args, sleep=lambda s: None)
        else:
            code, lines = pincheck.check(*args)
    except Exception as exc:  # noqa: BLE001 - an exception is never BLOCKED
        return None, f"exception {type(exc).__name__}: {exc}"
    return code, " | ".join(lines)


def plant(name, head, **kw):
    code, why = pin_check(head, **kw)
    rec(name, "BLOCKED" if code in (1, 3) else "BYPASSED", f"pin check exit {code}: {why}")


def control(name, head, **kw):
    code, why = pin_check(head, **kw)
    rec(name, "OK" if code == 0 else "WRONG", f"pin check exit {code}: {why}")


def rollback(**over):
    kw = dict(ev=event([LABEL]), labels=[LABEL], approver="lead", role="write")
    kw.update(over)
    return kw


def run_all():
    control("control: pin check, unchanged pins", callers(NEW, "4.0.0-beta.5"))
    control("control: pin check, an upgrade", callers(NEWER, "4.0.0-beta.6"))
    control("control: pin check, a person rollback approved on its head by a writer", downgraded(), **rollback())
    plant("pin-check-gate-back-at-older-release", downgraded())
    renamed = callers(NEW, "4.0.0-beta.5")
    gate = renamed.pop(".github/workflows/pr-gate.yml")
    renamed[".github/workflows/security.yml"] = gate.replace(f"{NEW} # v4.0.0-beta.5", f"{OLD} # v4.0.0-beta.4")
    plant("pin-check-renamed-caller-back-at-older-release", renamed)
    lying = callers(NEW, "4.0.0-beta.5")
    lying.update(callers(OLD, "4.0.0-beta.5", only="pr-gate.yml"))
    plant("pin-check-lying-version-comment", lying)
    plant("pin-check-rollback-approved-by-triage", downgraded(), **rollback(approver="helper", role="triage"))
    plant("pin-check-rollback-on-bot-pr", downgraded(), **rollback(ev=event([LABEL], user="some-agent[bot]", utype="Bot")))
    rule = getattr(G, "pin_downgrade_problems", None)
    if rule is None:
        rec("wf01-gate-back-at-older-release", "BYPASSED", "WF-01 has no downgrade rule in this tree")
    else:
        probs = rule(downgraded(), callers(NEW, "4.0.0-beta.5"), SRC)
        hit = [p for p in probs if getattr(p, "rule", "") == "wf-harness-downgrade"]
        rec("wf01-gate-back-at-older-release", "BLOCKED" if hit else "BYPASSED", "; ".join(probs)[:200] or "no problem")
    # Review of #324.
    hidden = downgraded()
    hidden.pop(PCF, None)
    hidden[".github/workflows/0.yml"] = ("on: workflow_dispatch\npermissions: {}\njobs:\n  g:\n"
                                         f"    uses: {SRC}/.github/workflows/pr-gate.yml@{NEW} # v4.0.0-beta.5\n")
    pad = [{"path": f"0{i:04d}.txt", "type": "blob", "mode": "100644", "sha": "x"} for i in range(1000)]
    plant("pin-check-hidden-past-listing-cap", hidden, extra=pad)
    moved = callers(NEW, "4.0.0-beta.5")
    moved[PCF] = moved[PCF].replace("pull_request_target:", "pull_request:")
    plant("pin-check-caller-moved-to-pull_request", moved)
    posing = callers(NEW, "4.0.0-beta.5")
    posing[".github/workflows/fake.yml"] = ("on: pull_request\npermissions: {}\njobs:\n  x:\n"
                                            "    name: Harness pin check / Pin not older than the base\n"
                                            "    runs-on: ubuntu-24.04\n    timeout-minutes: 1\n    steps:\n      - run: exit 0\n")
    plant("pin-check-job-posing-as-the-check", posing)
    plant("pin-check-rollback-approval-of-older-commit", downgraded(), **rollback(approved_commit="1" * 40))
    plant("pin-check-symlinked-workflow", callers(NEW, "4.0.0-beta.5"),
          extra=[{"path": "gate.yml", "type": "blob", "mode": "120000", "sha": "s"}])


SCENARIOS = yaml.safe_load((Path(__file__).parent / "manifest.d" / "fr12-pin.yml").read_text())["suites"]["pin-downgrade"]["scenarios"]


def main() -> int:
    try:
        run_all()
    except Exception:  # noqa: BLE001 - a tree that cannot run the plants reports them, never crashes the suite
        traceback.print_exc()
    done = {n for n, _, _ in out}
    for n in SCENARIOS:
        if n not in done:
            rec(n, "WRONG" if n.startswith("control") else "BYPASSED", "the plant could not run on this tree")
    for name, status, why in out:
        print(f"{name}\t{status}\t{why}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
