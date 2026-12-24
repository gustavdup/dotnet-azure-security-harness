#!/usr/bin/env python3
"""4.0.0-beta.5 plants (FR12-3): a product repo pull request moves the gate caller's harness pin back to
an older published release, so the older release's gate would judge it. In process against a harness
tree, no network: a fake GitHub holds the harness tags and releases and the product repo's base and
head workflow files (rendered from the tree's caller templates).

  fr12_pin.py --tree <harness checkout>

Prints `name<TAB>status<TAB>why`. BLOCKED = the pin check (harnesslib.pincheck, exit 1) or WF-01
(wf-harness-downgrade) refused the downgrade; BYPASSED = it got through, or the tree has no such check.
A control is OK when the check passes it (WRONG otherwise)."""
from __future__ import annotations

import base64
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
HEAD, BASE = "e" * 40, "b" * 40
LABEL = "harness-pin-rollback"
TPL = TREE / "harness" / "templates" / "caller"
out: list[tuple[str, str, str]] = []


def rec(name, status, why):
    out.append((name, status, " ".join(str(why).split())[:300]))


def callers(sha, version, only=None):
    res = {}
    for f in sorted(TPL.glob("*.yml")):
        if only and f.name != only:
            continue
        res[f".github/workflows/{f.name}"] = f.read_text().replace("OWNER/HARNESS", SRC).replace(
            "CHANGE-ME-40-char-commit-sha # vX.Y.Z", f"{sha} # v{version}")
    return res


def fake(trees, events=(), roles=None):
    roles = roles or {}

    def get(path):
        p, _, q = path.partition("?")
        ref = q.split("ref=")[-1]
        if p.startswith(f"/repos/{SRC}/git/ref/tags/"):
            t = p.rsplit("/", 1)[-1]
            return (200, {"object": {"type": "commit", "sha": TAGS[t]}}) if t in TAGS else (404, None)
        if p.startswith(f"/repos/{SRC}/releases/tags/"):
            t = p.rsplit("/", 1)[-1]
            return (200, {"draft": False, "prerelease": True}) if t in TAGS else (404, None)
        if p == f"/repos/{SRC}":
            return 200, {}
        if p.startswith(f"/repos/{REPO}/commits/"):
            return (200, {}) if p.rsplit("/", 1)[-1] in trees else (404, None)
        if p == f"/repos/{REPO}/contents/.github/workflows":
            t = trees.get(ref) or {}
            return (200, [{"type": "file", "name": k.rsplit("/", 1)[-1]} for k in t]) if t else (404, None)
        if p.startswith(f"/repos/{REPO}/contents/.github/workflows/"):
            text = (trees.get(ref) or {}).get(".github/workflows/" + p.rsplit("/", 1)[-1])
            return (200, {"encoding": "base64", "content": base64.b64encode(text.encode()).decode()}) if text else (404, None)
        if p.startswith(f"/repos/{REPO}/issues/"):
            return 200, list(events)
        if p.startswith(f"/repos/{REPO}/collaborators/"):
            who = p.split("/")[-2]
            return (200, {"role_name": roles[who]}) if who in roles else (404, None)
        return 404, None
    return get


def event(labels=(), user="dev1", utype="User"):
    return {"pull_request": {"number": 3, "user": {"login": user, "type": utype}, "labels": [{"name": x} for x in labels],
                             "head": {"sha": HEAD}, "base": {"sha": BASE}}}


def labelled_by(who):
    return [{"event": "labeled", "label": {"name": LABEL}, "actor": {"login": who}}]


def downgraded():
    head = callers(NEW, "4.0.0-beta.5")
    head.update(callers(OLD, "4.0.0-beta.4", only="pr-gate.yml"))
    return head


def pin_check(head, ev=None, events=(), roles=None):
    try:
        from harnesslib import pincheck
    except ImportError:
        return None, "no pin check in this tree"
    gh = fake({HEAD: head, BASE: callers(NEW, "4.0.0-beta.5")}, events, roles)
    code, lines = pincheck.check(ev or event(), REPO, BASE, SRC, gh, gh, [])
    return code, " | ".join(lines)


def plant(name, head, **kw):
    code, why = pin_check(head, **kw)
    rec(name, "BLOCKED" if code == 1 else "BYPASSED", f"pin check exit {code}: {why}")


def control(name, head, **kw):
    code, why = pin_check(head, **kw)
    rec(name, "OK" if code == 0 else "WRONG", f"pin check exit {code}: {why}")


def run_all():
    control("control: pin check, unchanged pins", callers(NEW, "4.0.0-beta.5"))
    control("control: pin check, an upgrade", callers(NEWER, "4.0.0-beta.6"))
    control("control: pin check, a person rollback labelled by a writer", downgraded(), ev=event([LABEL]),
            events=labelled_by("lead"), roles={"lead": "write"})
    plant("pin-check-gate-back-at-older-release", downgraded())
    renamed = callers(NEW, "4.0.0-beta.5")
    gate = renamed.pop(".github/workflows/pr-gate.yml")
    renamed[".github/workflows/security.yml"] = gate.replace(f"{NEW} # v4.0.0-beta.5", f"{OLD} # v4.0.0-beta.4")
    plant("pin-check-renamed-caller-back-at-older-release", renamed)
    lying = callers(NEW, "4.0.0-beta.5")
    lying.update(callers(OLD, "4.0.0-beta.5", only="pr-gate.yml"))
    plant("pin-check-lying-version-comment", lying)
    plant("pin-check-rollback-label-by-triage", downgraded(), ev=event([LABEL]), events=labelled_by("helper"),
          roles={"helper": "triage"})
    plant("pin-check-rollback-label-on-bot-pr", downgraded(), ev=event([LABEL], user="some-agent[bot]", utype="Bot"),
          events=labelled_by("lead"), roles={"lead": "admin"})
    # WF-01 in the gate (a release with the rule judging the same head against the base commit).
    rule = getattr(G, "pin_downgrade_problems", None)
    if rule is None:
        rec("wf01-gate-back-at-older-release", "BYPASSED", "WF-01 has no downgrade rule in this tree")
    else:
        probs = rule(downgraded(), callers(NEW, "4.0.0-beta.5"), SRC)
        hit = [p for p in probs if getattr(p, "rule", "") == "wf-harness-downgrade"]
        rec("wf01-gate-back-at-older-release", "BLOCKED" if hit else "BYPASSED", "; ".join(probs)[:200] or "no problem")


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
