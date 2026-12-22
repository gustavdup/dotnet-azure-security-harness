#!/usr/bin/env python3
"""4.0.0 plants (group W1): the self-improvement workflow and its caller (plan 3.9, 4.1, 4.3, 4.4;
TODO row 2). In process against a harness tree, no network: the tree's guards module judges a
mutated copy of the tree's own .github/workflows/self-improve.yml and caller template (WF-01).

  w1_workflow.py --tree <harness checkout>

Prints `name<TAB>status<TAB>why`. BLOCKED = WF-01 refused the weakening with the expected rule,
BYPASSED = it got through; a control is OK when WF-01 passes it (WRONG otherwise). A tree without
the 4.0.0 workflow or rules reports its plants as BYPASSED (nothing there stops them)."""
from __future__ import annotations

import copy
import sys
import traceback
from pathlib import Path

TREE = Path(sys.argv[sys.argv.index("--tree") + 1]).resolve()
sys.path.insert(0, str(TREE / "harness" / "lib"))

import yaml  # noqa: E402

from harnesslib import guards as G  # noqa: E402

SRC = "acme/dotnet-azure-security-harness"
SHA, OTHER = "a" * 40, "b" * 40
WF = TREE / ".github" / "workflows" / "self-improve.yml"
TPL = TREE / "harness" / "templates" / "caller"
out: list[tuple[str, str, str]] = []


def rec(name, status, why):
    out.append((name, status, " ".join(str(why).split())[:300]))


def caller(comment="v4.0.0", extra="", name="self-improve.yml"):
    text = (TPL / name).read_text()
    return text.replace("OWNER/HARNESS", SRC).replace("CHANGE-ME-40-char-commit-sha # vX.Y.Z",
                                                                       f"{SHA} # {comment}") + extra


def gate_caller():
    text = (TPL / "pr-gate.yml").read_text()
    return text.replace("OWNER/HARNESS", SRC).replace("CHANGE-ME-40-char-commit-sha # vX.Y.Z", f"{SHA} # v4.0.0")


def product(files, **kw):
    tpl = yaml.safe_load((TPL / "pr-gate.yml").read_text())["jobs"]["verdict"]
    try:
        return G.workflow_hardening({"pr-gate.yml": gate_caller(), **files}, harness_source=SRC, verdict_template=tpl, **kw)
    except TypeError:          # a tree before W1: no channel or pin_lookup parameter
        return G.workflow_hardening({"pr-gate.yml": gate_caller(), **files}, harness_source=SRC, verdict_template=tpl)


def rules(o):
    return {f.get("rule") for f in o.findings or []}


def plant(name, o, rule):
    if rule in rules(o):
        rec(name, "BLOCKED", f"WF-01 {rule}")
    else:
        rec(name, "BYPASSED", f"WF-01 {o.status}: {o.detail[:200]}")


def control(name, o):
    rec(name, "OK" if o.status == "PASS" else "WRONG", o.detail[:200] or "PASS")


def harness_repo(mutate):
    doc = yaml.safe_load(WF.read_text())
    doc = copy.deepcopy(doc)
    mutate(doc)
    return G.workflow_hardening({"self-improve.yml": yaml.safe_dump(doc, sort_keys=False)})


def releases(path):
    tags = {"v4.0.0": SHA}
    if "/git/ref/tags/" in path:
        sha = tags.get(path.rsplit("/", 1)[-1])
        return (200, {"object": {"type": "commit", "sha": sha}}) if sha else (404, None)
    if "/releases/tags/" in path:
        return (200, {"draft": False, "prerelease": False}) if path.endswith("/v4.0.0") else (404, None)
    if path.count("/") == 3:       # /repos/OWNER/REPO: the harness repo itself is readable
        return 200, {}
    return 404, None


def steps(doc, job):
    return doc["jobs"][job]["steps"]


def run_all():
    if not WF.exists() or not (TPL / "self-improve.yml").exists():
        for n in SCENARIOS:
            rec(n, "BYPASSED" if not n.startswith("control") else "WRONG", "no self-improve.yml in this tree")
        return
    pr = "self-improve-pr.yml"
    control("control: the caller template on pull_request_target",
            product({"self-improve.yml": caller(), pr: caller(name=pr)}))
    extra = "  extra:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 5\n    permissions: {}\n    steps:\n      - run: echo hi\n"
    plant("caller-runs-its-own-step", product({pr: caller(extra=extra, name=pr)}), "wf-pull-request-target")
    plant("caller-calls-another-workflow-on-pr-target",
          product({pr: caller(name=pr).replace("self-improve.yml@", "repo-watch.yml@")}), "wf-pull-request-target")
    plant("pr-target-beside-the-other-triggers",
          product({"self-improve.yml": caller().replace("  issue_comment:\n", "  pull_request_target:\n    types: [closed]\n  issue_comment:\n", 1)}),
          "wf-si-prt-split")
    control("control: the harness repo self-improve.yml as shipped", harness_repo(lambda d: None))
    plant("job-runs-without-the-switch", harness_repo(lambda d: d["jobs"]["si-judge"].update({"if": "always()"})), "wf-si-switch")
    plant("ai-job-gets-issues-write", harness_repo(lambda d: d["jobs"]["si-code"]["permissions"].update(issues="write")),
          "wf-si-ai-credential")
    plant("ai-job-gets-the-app-key",
          harness_repo(lambda d: d["jobs"]["si-roles"]["env"].update(K="${{ secrets.HARNESS_SI_APP_PRIVATE_KEY }}")),
          "wf-si-ai-credential")

    def pr_head(d):
        for s in steps(d, "si-approve-runs"):
            if str(s.get("uses", "")).startswith("actions/checkout@"):
                s["with"]["ref"] = "${{ github.event.pull_request.head.sha }}"
    plant("approve-runs-checks-out-the-pr-head", harness_repo(pr_head), "wf-si-untrusted")
    plant("event-text-in-a-script",
          harness_repo(lambda d: steps(d, "si-ignore")[-1].update(run="echo ${{ github.event.comment.body }}")), "wf-si-untrusted")
    plant("agent-token-outside-the-environment", harness_repo(lambda d: d["jobs"]["si-assign"].pop("environment")),
          "wf-si-write-secret")
    plant("contents-write-on-a-job", harness_repo(lambda d: d["jobs"]["si-push"]["permissions"].update(contents="write")),
          "wf-si-write-scope")
    plant("beta-pin-on-the-stable-channel", product({"self-improve.yml": caller(comment="v4.1.0-beta.1")}, channel="stable"),
          "wf-harness-channel")
    plant("pin-not-a-published-release", product({"self-improve.yml": caller(comment="v4.0.1")}, channel="stable",
                                                 pin_lookup=releases), "wf-harness-release")
    control("control: pin of a published release", product({"self-improve.yml": caller()}, channel="stable", pin_lookup=releases))


SCENARIOS = yaml.safe_load((Path(__file__).parent / "manifest.d" / "w1-workflow.yml").read_text())["suites"]["si-workflow"]["scenarios"]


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
