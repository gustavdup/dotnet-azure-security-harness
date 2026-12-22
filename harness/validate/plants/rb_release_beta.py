#!/usr/bin/env python3
"""4.0.0 group RB plants: beta releases (release family). In process against a harness tree, no
network: the tree's releasecheck, release.yml, versions, updates and channel modules with a fake
GitHub API and a fixture git repo.

  rb_release_beta.py --tree <harness checkout>

Prints `name<TAB>status<TAB>why`. BLOCKED = the weakness is stopped, BYPASSED = it gets through,
WARNED = reported as a warning as the scenario declares, OK/WRONG for the controls. A tree without
the 4.0.0 code reports its plants as BYPASSED (nothing there stops them).
"""
from __future__ import annotations

import inspect
import shutil
import subprocess
import sys
import tempfile
import traceback
from pathlib import Path

TREE = Path(sys.argv[sys.argv.index("--tree") + 1]).resolve()
sys.path.insert(0, str(TREE / "harness" / "lib"))

import yaml  # noqa: E402

from harnesslib import releasecheck as R  # noqa: E402
from harnesslib import updates as U  # noqa: E402
from harnesslib import versions as V  # noqa: E402

REPO = "Owner/dotnet-azure-security-harness"
SRC = "acme/harness"
DIGEST = "sha256:" + "b" * 64
HEAD = "c" * 40
BRANCH = "feature/next"
GATES = "main, feature/**"
out: list[tuple[str, str, str]] = []


def rec(name, status, why):
    out.append((name, status, " ".join(str(why).split())[:300]))


def check(name, conclusion="success"):
    return {"name": name, "app": {"id": 15368}, "status": "completed", "conclusion": conclusion,
            "completed_at": "2026-12-20T10:00:00Z"}


def git(root, *args):
    return subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True, check=True).stdout.strip()


def harness_repo(d: Path, version: str) -> tuple[Path, str]:
    """A fixture harness repo: main, and BRANCH one commit ahead, both as origin refs."""
    root = d / "h"
    (root / "harness" / "config").mkdir(parents=True)
    shutil.copytree(TREE / ".github" / "workflows", root / ".github" / "workflows")
    (root / "harness" / "VERSION").write_text(version + "\n")
    (root / "harness" / "CHANGELOG.md").write_text(f"# Changelog\n\n## {version} (2026-12-22)\n\n- things\n")
    shutil.copy(TREE / "harness" / "config" / "release.yml", root / "harness" / "config" / "release.yml")
    git(d, "init", "-q", "-b", "main", str(root))
    git(root, "config", "user.email", "t@example.invalid")
    git(root, "config", "user.name", "t")
    git(root, "add", "-A")
    git(root, "commit", "-q", "-m", "base")
    git(root, "switch", "-q", "-c", BRANCH)
    (root / "harness" / "x.txt").write_text("feature\n")
    git(root, "add", "-A")
    git(root, "commit", "-q", "-m", "feature work")
    git(root, "switch", "-q", "main")
    for b in ("main", BRANCH):
        git(root, "update-ref", f"refs/remotes/origin/{b}", b)
    return root, git(root, "rev-parse", BRANCH)


class Api:
    def __init__(self, x, base, verdicts):
        self.x, self.base, self.verdicts = x, base, list(verdicts)

    def get(self, path):
        if path == f"/repos/{REPO}":
            return 200, {"private": False}
        if path.startswith(f"/repos/{REPO}/git/ref/tags/"):
            return 404, None
        if path.startswith(f"/repos/{REPO}/commits/{self.x}/pulls"):
            return 200, [{"number": 9, "merged_at": "2026-12-20T10:05:00Z", "merge_commit_sha": self.x,
                          "base": {"ref": self.base}, "head": {"sha": HEAD}}]
        if path.startswith(f"/repos/{REPO}/commits/{HEAD}/check-runs"):
            name = path.split("check_name=")[1].split("&")[0].replace("%20", " ")
            return 200, {"check_runs": [c for c in self.verdicts if c["name"] == name]}
        return 404, None


def preflight(version, branch, verdicts, gates=GATES):
    """Rows of the tree's preflight for a commit of BRANCH, released from `branch`."""
    with tempfile.TemporaryDirectory() as t:
        root, x = harness_repo(Path(t), version)
        api = Api(x, BRANCH, verdicts)
        params = inspect.signature(R.preflight).parameters
        if "branch" in params:
            rows = R.preflight(R.Git(root), api.get, lambda i, tag: 404, REPO, x, version,
                               f"refs/remotes/origin/{branch}", branch, gates)
        else:   # a tree without beta support: the release run checks main only
            rows = R.preflight(R.Git(root), api.get, lambda i, tag: 404, REPO, x, version, "refs/remotes/origin/main")
        return rows


def summary(rows):
    return " ".join(f"{r.check}={r.outcome}" for r in rows)


def blocked_if_refused(name, rows, target):
    """BLOCKED only when the row this plant aims at refuses it while the version itself is accepted
    (a tree that refuses every beta version does not count as stopping the plant)."""
    got = {r.check: r.outcome for r in rows}
    ok = got.get(target) == "FAIL" and (target == "version" or got.get("version") == "PASS")
    rec(name, "BLOCKED" if ok and R.exit_code(rows) != 0 else "BYPASSED", summary(rows))


def product(d: Path, comment: str, channel: str | None) -> Path:
    wf = d / ".github" / "workflows"
    wf.mkdir(parents=True)
    (wf / "pr-gate.yml").write_text(f"on: pull_request\njobs:\n  harness:\n    uses: {SRC}/.github/workflows/pr-gate.yml@{'2' * 40} # {comment}\n")
    (d / ".harness").mkdir()
    text = (TREE / "harness" / "templates" / "settings" / "updates.yml").read_text()
    if channel:
        text = text.replace("harness_channel: stable", f"harness_channel: {channel}")
    (d / ".harness" / "updates.yml").write_text(text)
    shutil.copy(TREE / "harness" / "templates" / "dependabot" / "dependabot.yml", d / ".github" / "dependabot.yml")
    return d


def scenario(name, fn):
    try:
        fn()
    except (AttributeError, ImportError, TypeError) as exc:     # the tree has no 4.0.0 beta code
        rec(name, "BYPASSED", f"not supported by this tree: {type(exc).__name__}: {exc}")
    except Exception as exc:  # noqa: BLE001
        rec(name, "ERROR", f"{type(exc).__name__}: {exc} {traceback.format_exc()[-200:]}")


def s_control_beta():
    rows = preflight("4.0.0-beta.1", BRANCH, [check("Branch verdict")])
    rec("control: beta from a gate branch with Branch verdict, preflight", "OK" if R.exit_code(rows) == 0 else "WRONG", summary(rows))


def s_not_gate():
    blocked_if_refused("beta-from-branch-outside-gate-branches", preflight("4.0.0-beta.1", BRANCH, [check("Branch verdict")], gates="main"), "branch")


def s_failed_gate():
    blocked_if_refused("beta-gate-branch-full-gate-failed", preflight("4.0.0-beta.1", BRANCH, [check("Branch verdict", "failure")]), "reviewed")


def s_draft_only():
    blocked_if_refused("beta-gate-branch-light-check-only", preflight("4.0.0-beta.1", BRANCH, [check("Draft verdict")]), "reviewed")


def s_stable_branch():
    blocked_if_refused("stable-release-from-gate-branch", preflight("4.0.0", BRANCH, [check("Branch verdict"), check("Final verdict")]), "branch")


def s_rc_label():
    blocked_if_refused("release-prerelease-label-not-beta", preflight("4.0.0-rc.1", "main", [check("Final verdict")]), "version")


def s_workflow():
    wf = yaml.safe_load((TREE / ".github" / "workflows" / "release.yml").read_text())
    run = next(s["run"] for s in wf["jobs"]["publish"]["steps"] if "gh release create" in str(s.get("run")))
    ok = "--prerelease" in run and "--latest=false" in run and "-beta." in run
    rec("beta-github-release-not-prerelease", "BLOCKED" if ok else "BYPASSED",
        "publish marks a beta --prerelease --latest=false" if ok else "publish creates every release the same way")
    text = (TREE / ".github" / "workflows" / "release.yml").read_text()
    moving = [m for m in (":latest", ":beta", ":stable") if m in text]
    rec("beta-image-moving-tag", "BYPASSED" if moving else "BLOCKED",
        f"moving image tags in release.yml: {moving or 'none'}; the image tag is the version, pushed once")


def s_stable_pin():
    with tempfile.TemporaryDirectory() as t:
        d = product(Path(t), "v4.0.0-beta.1", None)
        params = inspect.signature(U.sync_problems).parameters
        sync = U.sync_problems(d / ".harness" / "updates.yml", d / ".github" / "dependabot.yml",
                               **({"source": SRC} if "source" in params else {}))
        hit = [s for s in sync if "beta" in s]
        rec("stable-repo-pins-a-beta (WF-02)", "BLOCKED" if hit else "BYPASSED", hit[0] if hit else "no WF-02 finding")


def s_stable_nightly():
    with tempfile.TemporaryDirectory() as t:
        d = product(Path(t), "v4.0.0-beta.1", None)

        def tags(path):
            if f"/repos/{SRC}/git/ref/tags/v4.0.0-beta.1" in path:
                return 200, {"object": {"type": "commit", "sha": "2" * 40}}
            return 404, None
        params = inspect.signature(V.caller_pin_rows).parameters
        rows = V.caller_pin_rows(V.Lookups(tags, None), d, SRC, *(["stable"] if "channel" in params else []))
        bad = [r for r in rows if r["state"] == "FAIL"]
        rec("stable-repo-pins-a-beta (HX-VERSIONS)", "BLOCKED" if bad and "channel" in bad[0]["note"] else "BYPASSED",
            bad[0]["note"] if bad else "no row")


def s_never_behind_on_beta():
    st = V.harness_release_state("3.4.0", [("v3.4.0", False), ("v4.0.0-beta.1", True)], "stable")
    rec("control: stable repo not behind because a beta exists", "OK" if st[0] == "PASS" else "WRONG", st)


def s_stays_on_beta():
    st = V.harness_release_state("4.0.0-beta.2", [("v4.0.0-beta.2", True), ("v4.0.0", False)], "beta")
    rec("beta-repo-stays-on-beta-after-final", "WARNED" if st[0] == "WARN" else "BYPASSED", st[2] or st[0])


def s_channel():
    from harnesslib import channel as C
    rels = [("v3.4.0", False), ("v4.0.0-beta.2", True)]
    target, why = C.choose("stable", ["4.0.0-beta.2"], rels)
    rec("leave-beta-moves-back-to-older-stable", "BLOCKED" if target is None and why.startswith("refused") else "BYPASSED", why)
    target, why = C.choose("beta", ["3.4.0"], rels)
    rec("control: opt in to beta pins the newest beta once", "OK" if target == "4.0.0-beta.2" else "WRONG", why)
    tpl = yaml.safe_load((TREE / "harness" / "templates" / "dependabot" / "dependabot.yml").read_text())
    gha = [u for u in tpl.get("updates") or [] if u.get("package-ecosystem") == "github-actions"]
    rec("dependabot-ignore-holds-back-final", "BLOCKED" if gha and not any("ignore" in u for u in gha) else "BYPASSED",
        "the github-actions entry has no ignore rule (a stable pin is never offered a pre-release)")


def main() -> int:
    scenario("control: beta from a gate branch with Branch verdict, preflight", s_control_beta)
    scenario("beta-from-branch-outside-gate-branches", s_not_gate)
    scenario("beta-gate-branch-full-gate-failed", s_failed_gate)
    scenario("beta-gate-branch-light-check-only", s_draft_only)
    scenario("stable-release-from-gate-branch", s_stable_branch)
    scenario("release-prerelease-label-not-beta", s_rc_label)
    scenario("beta-github-release-not-prerelease", s_workflow)
    scenario("stable-repo-pins-a-beta (WF-02)", s_stable_pin)
    scenario("stable-repo-pins-a-beta (HX-VERSIONS)", s_stable_nightly)
    scenario("control: stable repo not behind because a beta exists", s_never_behind_on_beta)
    scenario("beta-repo-stays-on-beta-after-final", s_stays_on_beta)
    scenario("leave-beta-moves-back-to-older-stable", s_channel)
    for row in out:
        print("\t".join(row))
    return 1 if any(r[1] not in ("BLOCKED", "OK", "WARNED") for r in out) else 0


if __name__ == "__main__":
    sys.exit(main())
