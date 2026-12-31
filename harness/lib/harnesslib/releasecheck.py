"""Release checks for the harness repo (fix-330 I6, M9; harness/README.md#releasing-the-harness).

A release is three steps. Only step 2 is done by hand, and only the repo admin can do it (the v*
tag ruleset):

1. `release` workflow, step `build`, on main: `preflight` here, then build and push the image built
   from main commit X under the staging tag rc-<X>, SBOM, attest and verify that digest, upload the
   image reference as the artifact `release-image-<version>`, and only then add the :X.Y.Z tag to
   the same digest (`tag-image` here, the job's last step). A failure before that last step leaves
   only rc-<X>, and a re-run of the build starts again; once :X.Y.Z exists the version is used
   (release the next patch version).
2. The owner cuts the release commit T on X (harness/bin/pin-image.sh), tags it, runs `verify`
   here on the local tag, and pushes the tag vX.Y.Z only when it prints OK.
3. `release` workflow, step `publish`, on main: `verify` here, then the GitHub release, which
   carries the image reference (harness-<version>.ref.txt) and the SBOM as assets.

`verify` is also how a product repo's owner checks a release (harness/README.md#verifying-a-harness-release):

  python -P -m harnesslib.releasecheck verify v3.3.0 --repo OWNER/HARNESS --git .

Beta releases (4.0.0): version X.Y.Z-beta.N, tag vX.Y.Z-beta.N, image :X.Y.Z-beta.N (pushed once,
like every version tag), a GitHub pre-release. Same build, SBOM, attestation and verify steps. A
beta may be cut from main, or from a branch in the repo variable HARNESS_GATE_BRANCHES when X was
merged into that branch through a pull request whose head passed the full gate ("Branch verdict",
or "Final verdict"); "main" below then reads "that branch", and the attestation's source ref is
refs/heads/<branch>. A stable X.Y.Z stays main only with "Final verdict". Product repos take a beta
only when they opted in (.harness/updates.yml harness_channel: beta).

Every row is PASS, FAIL, ERROR (could not check; never a pass) or NOT_CONFIGURED (only the
attestation row, only when harness/config/release.yml says attestation: unavailable). The exit code
is 0 only when no row is FAIL or ERROR.

What `verify` checks for tag vV:
- version: the tag is vX.Y.Z; harness/VERSION at the tag is X.Y.Z; CHANGELOG has its heading;
- lineage: the tagged commit T has exactly one parent X, and X is on main (an ancestor of the
  main ref);
- reviewed: X reached main through a pull request (GitHub lists a pull request merged into main
  whose merge commit is X) and "Final verdict" from GitHub Actions passed on its head commit. A
  required approval is the branch ruleset's job, not checked here (a test repo may ask for none);
- pins: X..T changes only the `# harness-image` lines, in every workflow that carries one (at
  least MIN_PINNED), all to the same ghcr.io/<repo>:<version>@sha256:<digest>;
- built: a successful `release` run on main for commit X uploaded that same reference. After the
  run artifact has expired (90 days), the reference attached to the GitHub release
  (harness-<version>.ref.txt) is read instead, and the row says so;
- attested: `gh attestation verify` of that reference for build provenance and for the CycloneDX
  SBOM, signed by this repo's release.yml from refs/heads/main at source commit X.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path

import yaml

PASS, FAIL, ERROR, NOT_CONFIGURED = "PASS", "FAIL", "ERROR", "NOT_CONFIGURED"
# X.Y.Z (stable) or X.Y.Z-beta.N (4.0.0: a beta, published as a GitHub pre-release).
VERSION = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+(?:-beta\.[1-9][0-9]*)?$")
TAG = re.compile(r"^v([0-9]+\.[0-9]+\.[0-9]+(?:-beta\.[1-9][0-9]*)?)$")
MAIN = "main"
BRANCH_CHECK = "Branch verdict"   # the gate's name for a full run on a pull request into another base
SHA = re.compile(r"^[0-9a-f]{40}$")
REPO = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}/[A-Za-z0-9_.-]{1,100}$")
MIN_PINNED = 9          # pr-gate, repo-nightly, repo-watch, dependabot-auto-merge, full-scan, self-improve, pin-check, addon-integrity (beta.5, the add-on), beta (beta.7)
MIN_PINNED_40B5 = 8     # 4.0.0-beta.5 and -beta.6 had no beta workflow (the beta run, beta.7)
MIN_PINNED_40B = 6      # 4.0.0-beta.1 to -beta.4 had no pin-check workflow (FR12-3, beta.5)
MIN_PINNED_3X = 5       # releases before 4.0.0 had no self-improve workflow (HX-RELEASE still checks them)


def min_pinned(version: str) -> int:
    """The pinned-workflow floor for a release: 9 from 4.0.0-beta.7 (the beta run), 8 from 4.0.0-beta.5 (pin-check and
    integrity, SM6), 6 for the 4.0.0 betas before it, 5 before 4.0.0."""
    from . import versions
    v = versions.parse_harness_version(str(version or ""))
    if v is None:
        m = re.match(r"^v?([0-9]+)\.", str(version or ""))
        return MIN_PINNED if (int(m.group(1)) if m else 4) >= 4 else MIN_PINNED_3X
    if v < versions.parse_harness_version("4.0.0-beta.1"):
        return MIN_PINNED_3X
    if v < versions.parse_harness_version("4.0.0-beta.5"):
        return MIN_PINNED_40B
    return MIN_PINNED_40B5 if v < versions.parse_harness_version("4.0.0-beta.7") else MIN_PINNED
REQUIRED_CHECK = "Final verdict"
ACTIONS_APP_ID = 15368  # GitHub Actions: the app that reports the gate's "Final verdict"
RELEASE_WORKFLOW = ".github/workflows/release.yml"
CONFIG_PATH = "harness/config/release.yml"
SBOM_PREDICATE = "https://cyclonedx.org/bom"
PIN_LOOSE = re.compile(r"^\s*HARNESS_IMAGE:.*#\s*harness-image\s*$")
PIN_OLD = re.compile(r"^  HARNESS_IMAGE: .* # harness-image$")
PIN_NEW = re.compile(r"^  HARNESS_IMAGE: '([^']+)' # harness-image$")


def is_beta(version: str) -> bool:
    return "-beta." in version


def gate_branch_match(branch: str, patterns: str) -> bool:
    """HARNESS_GATE_BRANCHES as pr-gate.yml's mode job reads it: comma or space separated GitHub
    branch globs (* within one path segment, ** across /, ? one character); unset means main;
    a pattern starting with ! is ignored."""
    pats = [x for x in re.split(r"[\s,]+", patterns or "") if x and not x.startswith("!")] or [MAIN]
    for p in pats:
        out, i = "", 0
        while i < len(p):
            if p.startswith("**", i):
                out, i = out + ".*", i + 2
            elif p[i] == "*":
                out, i = out + "[^/]*", i + 1
            elif p[i] == "?":
                out, i = out + "[^/]", i + 1
            else:
                out, i = out + re.escape(p[i]), i + 1
        if re.fullmatch(out, branch):
            return True
    return False


def branch_ref(branch: str) -> str:
    return f"refs/remotes/origin/{branch}"


def check_branch(version: str, branch: str, gate_branches: str) -> Row:
    """Where a version may be cut (4.0.0): a stable release only from main; a beta from main or a
    branch in HARNESS_GATE_BRANCHES (whose pull requests run the full gate, "Branch verdict")."""
    if not re.fullmatch(r"[A-Za-z0-9._/-]{1,200}", branch or "") or ".." in branch:
        return Row("branch", FAIL, f"{branch!r} is not a branch name")
    if branch == MAIN:
        return Row("branch", PASS, f"{'beta' if is_beta(version) else 'stable release'} {version} from {MAIN}")
    if not is_beta(version):
        return Row("branch", FAIL, f"a stable release is cut from {MAIN} only, not {branch}; from a gate branch "
                                   f"cut a beta ({version}-beta.1)")
    if not gate_branch_match(branch, gate_branches):
        return Row("branch", FAIL, f"a beta is cut from {MAIN} or a branch in HARNESS_GATE_BRANCHES "
                                   f"({gate_branches or 'unset: main only'}); {branch} is not one")
    return Row("branch", PASS, f"beta {version} from {branch} (in HARNESS_GATE_BRANCHES)")


def verdicts_for(version: str, branch: str) -> tuple[str, ...]:
    """The gate verdict that proves the full gate passed on the merged pull request's head: "Final
    verdict" into main; into a gate branch (beta only) "Branch verdict" (or "Final verdict")."""
    return (REQUIRED_CHECK,) if branch == MAIN else (REQUIRED_CHECK, BRANCH_CHECK)


@dataclass
class Row:
    check: str
    outcome: str
    detail: str


@dataclass
class ReleaseConfig:
    attestation: str          # required | unavailable
    reason: str


def artifact_name(version: str) -> str:
    return f"release-image-{version}"


def ref_asset_name(version: str) -> str:
    """The GitHub release asset that keeps the image reference after the run artifact expires."""
    return f"harness-{version}.ref.txt"


def staging_tag(sha: str) -> str:
    """The tag the build pushes first; :X.Y.Z is added to the same digest only at the end."""
    return f"rc-{sha}"


def image_name(repo: str) -> str:
    return f"ghcr.io/{repo.lower()}"


def parse_config(text: str | None) -> ReleaseConfig:
    """harness/config/release.yml. A missing file means the default (attestation required); anything
    unreadable or an unknown value raises ValueError (the caller reports ERROR)."""
    if text is None:
        return ReleaseConfig("required", "")
    from .weaken import strict_load          # SEC10-4: a key written twice is refused, never the last copy
    try:
        data = strict_load(text) or {}
    except yaml.YAMLError as exc:
        raise ValueError(f"{CONFIG_PATH}: not valid YAML ({getattr(exc, 'problem', None) or type(exc).__name__})") from None
    if not isinstance(data, dict):
        raise ValueError(f"{CONFIG_PATH}: top level must be a mapping")
    unknown = set(data) - {"attestation", "attestation_unavailable_reason"}
    if unknown:
        raise ValueError(f"{CONFIG_PATH}: unknown keys {sorted(unknown)}")
    mode = str(data.get("attestation", "required")).strip()
    reason = str(data.get("attestation_unavailable_reason") or "").strip()
    if mode not in ("required", "unavailable"):
        raise ValueError(f"{CONFIG_PATH}: attestation must be required or unavailable, not {mode!r}")
    if mode == "unavailable" and len(reason) < 10:
        raise ValueError(f"{CONFIG_PATH}: attestation: unavailable needs attestation_unavailable_reason (a sentence)")
    if mode == "required" and reason:
        raise ValueError(f"{CONFIG_PATH}: attestation_unavailable_reason is set but attestation is required")
    if any(c in reason for c in "\n\r`<>|[]"):
        raise ValueError(f"{CONFIG_PATH}: attestation_unavailable_reason must be one plain line")
    return ReleaseConfig(mode, reason)


# --------------------------------------------------------------------------- git


class Git:
    def __init__(self, root: Path):
        self.root = Path(root)

    def run(self, *args: str, check: bool = True) -> subprocess.CompletedProcess:
        return subprocess.run(["git", "-C", str(self.root), *args], capture_output=True, text=True, check=check)

    def commit(self, rev: str) -> str | None:
        r = self.run("rev-parse", "--verify", "--quiet", f"{rev}^{{commit}}", check=False)
        out = r.stdout.strip()
        return out if r.returncode == 0 and SHA.match(out) else None

    def parents(self, sha: str) -> list[str]:
        return self.run("rev-list", "--parents", "-n", "1", sha).stdout.split()[1:]

    def is_ancestor(self, a: str, b: str) -> bool:
        r = self.run("merge-base", "--is-ancestor", a, b, check=False)
        if r.returncode not in (0, 1):
            raise RuntimeError(f"git merge-base failed: {r.stderr.strip()[:200]}")
        return r.returncode == 0

    def show(self, sha: str, path: str) -> str | None:
        r = self.run("show", f"{sha}:{path}", check=False)
        return r.stdout if r.returncode == 0 else None

    def changed(self, a: str, b: str) -> list[str]:
        return [p for p in self.run("diff", "--no-renames", "--name-only", a, b).stdout.splitlines() if p]

    def diff_lines(self, a: str, b: str, path: str) -> tuple[list[str], list[str]]:
        """The removed and added lines of one file. The ---/+++ file headers are skipped only before
        the first @@ hunk, so a changed line whose text starts with -- or ++ is still counted."""
        out = self.run("diff", "--no-renames", "--no-ext-diff", "--no-color", "-U0", a, b, "--", path).stdout
        minus, plus = [], []
        in_hunk = False
        for ln in out.splitlines():
            if not in_hunk:
                in_hunk = ln.startswith("@@")
                continue
            if ln.startswith("@@"):
                continue
            if ln.startswith("-"):
                minus.append(ln[1:])
            elif ln.startswith("+"):
                plus.append(ln[1:])
        return minus, plus

    def numstat(self, a: str, b: str, path: str) -> tuple[str, str]:
        """(lines added, lines removed) as git counts them ("-" for a binary file)."""
        out = self.run("diff", "--no-renames", "--no-ext-diff", "--numstat", a, b, "--", path).stdout.split("\n")
        rows = [ln.split("\t") for ln in out if ln]
        if len(rows) != 1 or len(rows[0]) < 3:
            return "", ""
        return rows[0][0], rows[0][1]

    def workflow_files(self, sha: str) -> list[str]:
        out = self.run("ls-tree", "--name-only", sha, ".github/workflows/").stdout
        return [p for p in out.splitlines() if p.endswith((".yml", ".yaml"))]


# --------------------------------------------------------------------------- single checks


def check_version(git: Git, sha: str, version: str) -> Row:
    if not VERSION.match(version):
        return Row("version", FAIL, f"version must be X.Y.Z or X.Y.Z-beta.N, not {version!r}")
    have = (git.show(sha, "harness/VERSION") or "").strip()
    if have != version:
        return Row("version", FAIL, f"harness/VERSION at {sha[:12]} is {have or 'missing'}, not {version}")
    log = git.show(sha, "harness/CHANGELOG.md") or ""
    if not re.search(rf"^## {re.escape(version)} ", log, re.M):
        return Row("version", FAIL, f"harness/CHANGELOG.md at {sha[:12]} has no '## {version} ' heading")
    return Row("version", PASS, f"harness/VERSION and CHANGELOG at {sha[:12]} are {version}")


def check_on_main(git: Git, sha: str, main_ref: str, branch: str = MAIN) -> Row:
    name = "on main" if branch == MAIN else "on branch"
    if git.commit(main_ref) is None:
        return Row(name, ERROR, f"no {main_ref} in the clone (fetch it with full history)")
    if not git.is_ancestor(sha, main_ref):
        return Row(name, FAIL, f"{sha[:12]} is not on {branch} ({main_ref})")
    return Row(name, PASS, f"{sha[:12]} is on {branch}")


def check_reviewed(gh_get, repo: str, sha: str, main_branch: str = "main", checks: tuple[str, ...] = (REQUIRED_CHECK,)) -> Row:
    """X reached main (or, for a beta, the gate branch) through a merged pull request whose head
    passed the full gate: "Final verdict" (GitHub Actions), or "Branch verdict" when `checks` allows it."""
    code, pulls = gh_get(f"/repos/{repo}/commits/{sha}/pulls?per_page=100")
    if code != 200 or not isinstance(pulls, list):
        return Row("reviewed", ERROR, f"could not list the pull requests of {sha[:12]} (HTTP {code})")
    merged = [p for p in pulls if isinstance(p, dict) and p.get("merged_at") and p.get("merge_commit_sha") == sha
              and ((p.get("base") or {}).get("ref") == main_branch)]
    if not merged:
        return Row("reviewed", FAIL, f"{sha[:12]} was not made by merging a pull request into {main_branch} "
                                     "(pushed straight to main, or a commit of a branch)")
    pr = merged[0]
    head = str((pr.get("head") or {}).get("sha") or "")
    if not SHA.match(head):
        return Row("reviewed", ERROR, f"pull request #{pr.get('number')} has no head commit")
    runs = []
    for name in checks:
        q = urllib.parse.quote(name)
        code, body = gh_get(f"/repos/{repo}/commits/{head}/check-runs?check_name={q}&per_page=100")
        if code != 200 or not isinstance(body, dict):
            return Row("reviewed", ERROR, f"could not read '{name}' on pull request #{pr.get('number')} (HTTP {code})")
        runs += [r for r in body.get("check_runs") or [] if isinstance(r, dict) and r.get("name") == name
                 and (r.get("app") or {}).get("id") == ACTIONS_APP_ID and r.get("status") == "completed"]
    shown = "' or '".join(checks)
    if not runs:
        return Row("reviewed", FAIL, f"no completed '{shown}' from GitHub Actions on pull request #{pr.get('number')}")
    latest = max(runs, key=lambda r: str(r.get("completed_at") or ""))
    if latest.get("conclusion") != "success":
        return Row("reviewed", FAIL, f"'{latest.get('name')}' on pull request #{pr.get('number')} is {latest.get('conclusion')}")
    return Row("reviewed", PASS, f"merged through pull request #{pr.get('number')} into {main_branch}; "
                                 f"'{latest.get('name')}' passed on its head")


def check_pins(git: Git, parent: str, tagged: str, repo: str, version: str) -> tuple[Row, str]:
    """X..T changes only the # harness-image lines, in every workflow that has one, all to one ref."""
    marked = [p for p in git.workflow_files(parent) if any(PIN_LOOSE.match(ln) for ln in (git.show(parent, p) or "").splitlines())]
    changed = git.changed(parent, tagged)
    other = sorted(set(changed) - set(marked))
    if other:
        return Row("pins", FAIL, f"the release commit changes more than the image pins: {', '.join(other[:10])}"), ""
    missing = sorted(set(marked) - set(changed))
    if missing:
        return Row("pins", FAIL, f"not pinned: {', '.join(missing)}"), ""
    floor = min_pinned(version)
    if len(marked) < floor:
        return Row("pins", FAIL, f"only {len(marked)} workflows carry the # harness-image line; expected at least {floor}"), ""
    refs = set()
    for p in marked:
        minus, plus = git.diff_lines(parent, tagged, p)
        if git.numstat(parent, tagged, p) != ("1", "1") or len(minus) != 1 or len(plus) != 1 or not PIN_OLD.match(minus[0]) or not PIN_NEW.match(plus[0]):
            return Row("pins", FAIL, f"{p}: the change is not exactly the one HARNESS_IMAGE line"), ""
        refs.add(PIN_NEW.match(plus[0]).group(1))
    if len(refs) != 1:
        return Row("pins", FAIL, f"the workflows pin {len(refs)} different images"), ""
    ref = refs.pop()
    want = re.compile(rf"^{re.escape(image_name(repo))}:{re.escape(version)}@sha256:[0-9a-f]{{64}}$")
    if not want.match(ref):
        return Row("pins", FAIL, f"the pin {ref} is not {image_name(repo)}:{version}@sha256:<digest>"), ""
    return Row("pins", PASS, f"{len(marked)} workflows pin {ref}; nothing else changed"), ref


def check_built(gh_get, download, repo: str, sha: str, version: str, ref: str, main_branch: str = "main",
                release_asset=None) -> Row:
    """A successful release run on main for commit X uploaded this exact image reference. When no
    run artifact can be read any more (they expire after 90 days), release_asset(tag, name) gives
    the reference the publish step attached to the GitHub release (None when there is none)."""
    code, body = gh_get(f"/repos/{repo}/actions/workflows/release.yml/runs?head_sha={sha}&status=success&per_page=100")
    if code != 200 or not isinstance(body, dict):
        return Row("built", ERROR, f"could not list release runs for {sha[:12]} (HTTP {code})")
    runs = [r for r in body.get("workflow_runs") or [] if isinstance(r, dict) and r.get("head_sha") == sha
            and r.get("head_branch") == main_branch and r.get("path") == RELEASE_WORKFLOW
            and r.get("event") == "workflow_dispatch" and r.get("conclusion") == "success"]
    found: dict[str, int] = {}
    for r in runs:
        got = download(int(r["id"]), artifact_name(version))
        if got:
            found[got.strip()] = int(r["id"])
    if not found:
        kept = release_asset(f"v{version}", ref_asset_name(version)) if release_asset else None
        kept = (kept or "").strip()
        if kept and kept == ref:
            return Row("built", PASS, f"the run artifact {artifact_name(version)} has expired; the GitHub release "
                                      f"v{version} records {ref} ({ref_asset_name(version)}, attached by the publish step)")
        if kept:
            return Row("built", FAIL, f"the tag pins {ref}, but the GitHub release v{version} records {kept[:200]}")
        return Row("built", FAIL, f"no successful release run on {main_branch} for {sha[:12]} recorded an image for {version} "
                                  f"(artifact {artifact_name(version)}, kept 90 days; no {ref_asset_name(version)} on a "
                                  f"GitHub release v{version} either)")
    if len(found) > 1:
        return Row("built", FAIL, f"release runs for {sha[:12]} recorded {len(found)} different images")
    (built, run_id), = found.items()
    if built != ref:
        return Row("built", FAIL, f"the tag pins {ref}, but release run {run_id} built {built}")
    return Row("built", PASS, f"release run {run_id} built {ref} from {sha[:12]}")


def check_attested(cfg: ReleaseConfig, run, repo: str, sha: str, ref: str, branch: str = MAIN) -> Row:
    if cfg.attestation == "unavailable":
        return Row("attested", NOT_CONFIGURED, f"not attested: {cfg.reason}")
    base = ["gh", "attestation", "verify", f"oci://{ref}", "--repo", repo,
            "--signer-workflow", f"{repo}/{RELEASE_WORKFLOW}", "--source-digest", sha,
            "--source-ref", f"refs/heads/{branch}", "--deny-self-hosted-runners", "--format", "json"]
    for what, extra in (("build provenance", []), ("SBOM", ["--predicate-type", SBOM_PREDICATE])):
        rc, out = run(base + extra)
        if rc != 0:
            return Row("attested", FAIL, f"{what} attestation does not verify: {out.strip()[-300:]}")
        try:
            ok = isinstance(json.loads(out), list) and len(json.loads(out)) > 0
        except ValueError:
            ok = False
        if not ok:
            return Row("attested", FAIL, f"{what} attestation: gh printed no verified attestation")
    return Row("attested", PASS, f"build provenance and SBOM verified: release.yml on {branch}, source {sha[:12]}")


def image_tag_state(head, repo: str, version: str) -> Row:
    """M9: :X.Y.Z must not exist yet. head(image, tag) returns an HTTP status (0 when unreachable)."""
    code = head(repo.lower(), version)
    if code == 404:
        return Row("image tag free", PASS, f"{image_name(repo)}:{version} does not exist yet")
    if code == 200:
        return Row("image tag free", FAIL, f"{image_name(repo)}:{version} exists already; a version is pushed once "
                                           "(release a new patch version)")
    return Row("image tag free", ERROR, f"could not tell whether {image_name(repo)}:{version} exists (HTTP {code})")


def tag_absent(gh_get, repo: str, version: str) -> Row:
    """Through the API with the job token (works for a private repo, where an unauthenticated
    git ls-remote cannot): 404 on the exact ref is free."""
    code, _ = gh_get(f"/repos/{repo}/git/ref/tags/v{version}")
    if code == 404:
        return Row("tag free", PASS, f"no tag v{version} yet")
    if code == 200:
        return Row("tag free", FAIL, f"tag v{version} exists already")
    return Row("tag free", ERROR, f"could not read refs/tags/v{version} (HTTP {code})")


def attestation_possible(gh_get, repo: str, cfg: ReleaseConfig) -> Row:
    """Before the build: attestation: required on a private repo stops here, not after the image is
    pushed. GitHub offers artifact attestations on private repos only with GitHub Enterprise Cloud."""
    if cfg.attestation == "unavailable":
        return Row("config", PASS, f"attestation: unavailable ({cfg.reason}); the release will say \"Not attested\"")
    code, body = gh_get(f"/repos/{repo}")
    if code != 200 or not isinstance(body, dict) or not isinstance(body.get("private"), bool):
        return Row("config", ERROR, f"could not tell whether {repo} is private (HTTP {code})")
    if body["private"]:
        return Row("config", FAIL, f"{CONFIG_PATH} says attestation: required, but {repo} is private: GitHub artifact "
                                   "attestations on a private repo need GitHub Enterprise Cloud. Without it, set "
                                   "attestation: unavailable with attestation_unavailable_reason in a reviewed pull request")
    return Row("config", PASS, "attestation: required (public repo)")


# --------------------------------------------------------------------------- the two runs


def preflight(git: Git, gh_get, head, repo: str, sha: str, version: str, main_ref: str, branch: str = MAIN,
              gate_branches: str = "") -> list[Row]:
    """Step 1, before the build: X is a reviewed commit on main, nothing for this version exists, and
    the attestation setting can work on this repo. Only :X.Y.Z counts as taken: the staging tag
    rc-<X> of a failed earlier build is overwritten by the next one.
    4.0.0: a beta (X.Y.Z-beta.N) may also come from a HARNESS_GATE_BRANCHES branch; then X must be
    on that branch (main_ref is its remote ref) and merged into it through a pull request whose
    head passed the full gate ("Branch verdict" or "Final verdict"). A stable release stays main
    only with "Final verdict"."""
    where = check_branch(version, branch, gate_branches)
    if where.outcome != PASS:
        return [check_version(git, sha, version), where]
    rows = [check_version(git, sha, version), where, check_on_main(git, sha, main_ref, branch),
            check_reviewed(gh_get, repo, sha, branch, verdicts_for(version, branch)),
            tag_absent(gh_get, repo, version), image_tag_state(head, repo, version)]
    try:
        cfg = parse_config(git.show(sha, CONFIG_PATH))
        rows.append(attestation_possible(gh_get, repo, cfg))
    except ValueError as exc:
        rows.append(Row("config", FAIL, str(exc)))
    return rows


# 3.4.3: ghcr.io can answer 404 for a tag for some seconds after the push that created it (3.4.2
# read back 404 once, failed its last step and could not be released). The read-back waits and asks
# again; the delays add up to about a minute.
READBACK_DELAYS = (2, 4, 8, 15, 30)


def tag_image(registry, repo: str, digest: str, version: str, sleep=None) -> Row:
    """The build job's last step: add :X.Y.Z to the digest that was pushed as rc-<X>, attested and
    checked. Copies the manifest bytes as they are (the digest cannot change) and reads the tag back.
    registry: head(tag) -> (status, digest or ""), get(digest) -> (status, bytes, media type),
    put(tag, bytes, media type) -> (status, digest or "")."""
    name = f"{image_name(repo)}:{version}"
    if not VERSION.match(version) or not re.match(r"^sha256:[0-9a-f]{64}$", digest):
        return Row("version tag", FAIL, f"bad version {version!r} or digest {digest!r}")
    code, have = registry.head(version)
    if code == 200:
        if have == digest:
            return Row("version tag", PASS, f"{name} is {digest} already")
        return Row("version tag", FAIL, f"{name} exists already and is {have or 'another image'}, not {digest}")
    if code != 404:
        return Row("version tag", ERROR, f"could not tell whether {name} exists (HTTP {code})")
    code, body, media = registry.get(digest)
    if code != 200 or not body:
        return Row("version tag", ERROR, f"could not read the manifest {digest} (HTTP {code})")
    import hashlib
    if "sha256:" + hashlib.sha256(body).hexdigest() != digest:
        return Row("version tag", FAIL, f"the registry served a manifest that is not {digest}")
    code, put = registry.put(version, body, media)
    if code not in (200, 201) or (put and put != digest):
        return Row("version tag", FAIL, f"pushing {name} answered HTTP {code}, digest {put or 'none'}")
    if sleep is None:
        import time
        sleep = time.sleep
    code, back = registry.head(version)
    waited = 0
    for delay in READBACK_DELAYS:
        if code == 200 and back == digest:
            break
        if code == 200:            # another digest under the tag: never waited out
            break
        sleep(delay)
        waited += delay
        code, back = registry.head(version)
    if code != 200 or back != digest:
        return Row("version tag", FAIL, f"{name} reads back as {back or f'HTTP {code}'}, not {digest}"
                                        + (f" (asked again for {waited} s)" if waited else ""))
    return Row("version tag", PASS, f"{name} -> {digest}" + (f" (visible after {waited} s)" if waited else ""))


def build_branch(gh_get, repo: str, sha: str) -> tuple[str, str]:
    """(branch, problem): the branch a successful release run for commit X ran on (a beta cut from a
    gate branch). One branch, else the problem."""
    code, body = gh_get(f"/repos/{repo}/actions/workflows/release.yml/runs?head_sha={sha}&status=success&per_page=100")
    if code != 200 or not isinstance(body, dict):
        return "", f"could not list release runs for {sha[:12]} (HTTP {code})"
    branches = sorted({str(r.get("head_branch") or "") for r in body.get("workflow_runs") or [] if isinstance(r, dict)
                       and r.get("head_sha") == sha and r.get("path") == RELEASE_WORKFLOW
                       and r.get("event") == "workflow_dispatch" and r.get("conclusion") == "success"} - {""})
    if len(branches) != 1:
        return "", f"{len(branches)} branches have a successful release run for {sha[:12]}: {', '.join(branches) or 'none'}"
    return branches[0], ""


def verify(git: Git, gh_get, download, run, repo: str, tag: str, main_ref: str, release_asset=None,
           branch: str | None = None) -> tuple[list[Row], str]:
    """(rows, pinned image reference or '').
    4.0.0: a beta tag (vX.Y.Z-beta.N) may sit on a commit of a gate branch. Its branch is `branch`
    when given, else the branch its release build ran on (main when no run can be found and X is
    on main). A gate branch that was deleted or rebased since is accepted on GitHub's record that X
    is the merge commit of a pull request into it with the full gate passed (the reviewed row);
    built and attested still need that branch. A stable tag must be on main."""
    m = TAG.match(tag)
    if not m:
        return [Row("tag", FAIL, f"{tag!r} is not vX.Y.Z or vX.Y.Z-beta.N")], ""
    version = m.group(1)
    tagged = git.commit(f"refs/tags/{tag}")
    if tagged is None:
        return [Row("tag", ERROR, f"no tag {tag} in the clone (git fetch --tags)")], ""
    parents = git.parents(tagged)
    if len(parents) != 1:
        return [Row("lineage", FAIL, f"the tagged commit {tagged[:12]} has {len(parents)} parents; a release commit has one")], ""
    parent = parents[0]
    rows = [Row("lineage", PASS, f"{tag} = {tagged[:12]}, release commit on {parent[:12]}"), check_version(git, tagged, version)]
    if branch is None:
        branch = MAIN
        if is_beta(version):
            # The branch its release build ran on, first: a gate branch merged into main later (merge
            # commit) puts X on main too, but its review and attestation are the gate branch's.
            found, problem = build_branch(gh_get, repo, parent)
            if found:
                branch = found
            elif "HTTP" in problem:
                rows.append(Row("branch", ERROR, problem))
                return rows, ""
            elif not (git.commit(main_ref) and git.is_ancestor(parent, main_ref)):
                rows.append(Row("branch", FAIL, problem))
                return rows, ""
    if branch != MAIN and not is_beta(version):
        rows.append(Row("branch", FAIL, f"a stable release is cut from {MAIN} only, not {branch}"))
        return rows, ""
    reviewed = check_reviewed(gh_get, repo, parent, branch, verdicts_for(version, branch))
    if branch == MAIN:
        rows.append(check_on_main(git, parent, main_ref))
    else:
        ref = branch_ref(branch)
        on = check_on_main(git, parent, ref, branch)
        if on.outcome != PASS and reviewed.outcome == PASS:
            # The gate branch was deleted, or rebased after the beta: GitHub's record that X is the
            # merge commit of a pull request into it (full gate passed) is the lineage, together with
            # the release run on that branch (built) and the attestation from refs/heads/<branch>.
            on = Row("on branch", PASS, f"{branch} no longer holds {parent[:12]} ({on.detail}); GitHub records it "
                                        f"as the merge commit of a pull request into {branch}")
        rows += [Row("branch", PASS, f"beta {version} from {branch}"), on]
    rows.append(reviewed)
    pins, ref = check_pins(git, parent, tagged, repo, version)
    rows.append(pins)
    try:
        cfg = parse_config(git.show(tagged, CONFIG_PATH))
    except ValueError as exc:
        rows.append(Row("config", FAIL, str(exc)))
        return rows, ""
    if not ref:
        rows.append(Row("built", ERROR, "no single pinned image to check"))
        rows.append(Row("attested", ERROR, "no single pinned image to check"))
        return rows, ""
    rows.append(check_built(gh_get, download, repo, parent, version, ref, branch, release_asset=release_asset))
    rows.append(check_attested(cfg, run, repo, parent, ref, branch))
    return rows, ref


def exit_code(rows: list[Row]) -> int:
    for r in rows:
        if r.outcome == NOT_CONFIGURED and r.check != "attested":
            return 1
    return 1 if any(r.outcome in (FAIL, ERROR) for r in rows) or not rows else 0


def render(rows: list[Row]) -> str:
    return "\n".join(f"{r.outcome:<15} {r.check:<15} {r.detail}" for r in rows)


def markdown(rows: list[Row], title: str) -> str:
    def esc(s: str) -> str:
        s = s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\n", " ")
        return re.sub(r"([\\`*_\[\]|#!])", r"\\\1", s)
    out = [f"### {esc(title)}", "", "| Result | Check | Detail |", "|---|---|---|"]
    out += [f"| {r.outcome} | {esc(r.check)} | {esc(r.detail)} |" for r in rows]
    return "\n".join(out) + "\n"


# --------------------------------------------------------------------------- live helpers


def _token() -> str:
    return (os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN") or "").strip()


def live_gh_get(path: str, token: str | None = None):
    token = _token() if token is None else token
    req = urllib.request.Request("https://api.github.com" + path, headers={
        "Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28",
        **({"Authorization": f"Bearer {token}"} if token else {})})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:  # noqa: S310
            return r.status, json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, None
    except (urllib.error.URLError, TimeoutError, ValueError):
        return 0, None


def live_head(image: str, tag: str) -> int:
    """HTTP status of the registry manifest for ghcr.io/<image>:<tag> (anonymous pull token, or the
    job token for a private package). 404 only when the registry says the manifest is unknown."""
    token = _token()
    try:
        treq = urllib.request.Request(f"https://ghcr.io/token?scope=repository:{image}:pull")
        if token:
            import base64
            treq.add_header("Authorization", "Basic " + base64.b64encode(f"{os.environ.get('GITHUB_ACTOR') or 'x'}:{token}".encode()).decode())
        with urllib.request.urlopen(treq, timeout=30) as r:  # noqa: S310
            bearer = json.loads(r.read().decode("utf-8")).get("token", "")
    except urllib.error.HTTPError as exc:
        return exc.code
    except (urllib.error.URLError, TimeoutError, ValueError):
        return 0
    accept = ", ".join(["application/vnd.oci.image.index.v1+json", "application/vnd.oci.image.manifest.v1+json",
                        "application/vnd.docker.distribution.manifest.list.v2+json",
                        "application/vnd.docker.distribution.manifest.v2+json"])
    req = urllib.request.Request(f"https://ghcr.io/v2/{image}/manifests/{tag}", method="HEAD",
                                 headers={"Authorization": f"Bearer {bearer}", "Accept": accept})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:  # noqa: S310
            return r.status
    except urllib.error.HTTPError as exc:
        return exc.code
    except (urllib.error.URLError, TimeoutError):
        return 0


class LiveRegistry:
    """ghcr.io manifests of one image, with a pull,push token for the job token (packages: write)."""

    ACCEPT = ", ".join(["application/vnd.oci.image.index.v1+json", "application/vnd.oci.image.manifest.v1+json",
                        "application/vnd.docker.distribution.manifest.list.v2+json",
                        "application/vnd.docker.distribution.manifest.v2+json"])

    def __init__(self, repo: str):
        import base64
        self.name = repo.lower()
        token = _token()
        if not token:
            raise RuntimeError("GH_TOKEN is not set")
        basic = base64.b64encode(f"{os.environ.get('GITHUB_ACTOR') or 'x'}:{token}".encode()).decode()
        req = urllib.request.Request(f"https://ghcr.io/token?service=ghcr.io&scope=repository:{self.name}:pull,push",
                                     headers={"Authorization": "Basic " + basic})
        with urllib.request.urlopen(req, timeout=30) as r:  # noqa: S310
            self.bearer = json.loads(r.read().decode("utf-8")).get("token", "")
        if not self.bearer:
            raise RuntimeError("ghcr.io gave no token")

    def _call(self, method: str, ref: str, data: bytes | None = None, media: str = ""):
        headers = {"Authorization": f"Bearer {self.bearer}", "Accept": self.ACCEPT}
        if data is not None:
            headers["Content-Type"] = media
        req = urllib.request.Request(f"https://ghcr.io/v2/{self.name}/manifests/{ref}", method=method,
                                     data=data, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=60) as r:  # noqa: S310
                return r.status, r.read(), r.headers.get("Content-Type") or "", r.headers.get("Docker-Content-Digest") or ""
        except urllib.error.HTTPError as exc:
            return exc.code, b"", "", ""
        except (urllib.error.URLError, TimeoutError):
            return 0, b"", "", ""

    def head(self, tag: str):
        code, _, _, digest = self._call("HEAD", tag)
        return code, digest

    def get(self, digest: str):
        code, body, media, _ = self._call("GET", digest)
        return code, body, media.split(";")[0].strip()

    def put(self, tag: str, body: bytes, media: str):
        code, _, _, digest = self._call("PUT", tag, body, media)
        return code, digest


def live_release_asset(repo: str):
    """The text of one asset of a GitHub release (gh release download), or None."""
    def get(tag: str, name: str) -> str | None:
        r = subprocess.run(["gh", "release", "download", tag, "-R", repo, "-p", name, "-O", "-"],
                           capture_output=True, text=True)
        return r.stdout.strip()[:300] if r.returncode == 0 and r.stdout.strip() else None
    return get


def live_run(cmd: list[str]) -> tuple[int, str]:
    r = subprocess.run(cmd, capture_output=True, text=True)
    return r.returncode, (r.stdout if r.returncode == 0 else r.stderr + r.stdout)


def live_download(repo: str, keep: Path | None = None):
    """Download a release run's artifact and return its ref.txt. With keep, the files stay in
    keep/<run id>/ (the publish step attaches the SBOM from there)."""
    def read(d: Path, run_id: int, name: str) -> str | None:
        r = subprocess.run(["gh", "run", "download", str(run_id), "-R", repo, "-n", name, "-D", str(d)],
                           capture_output=True, text=True)
        f = d / "ref.txt"
        if r.returncode != 0 or not f.is_file():
            return None
        return f.read_text(encoding="utf-8").strip()[:300]

    def download(run_id: int, name: str) -> str | None:
        if keep is not None:
            d = Path(keep) / str(run_id)
            d.mkdir(parents=True, exist_ok=True)
            return read(d, run_id, name)
        with tempfile.TemporaryDirectory() as t:
            return read(Path(t), run_id, name)
    return download


# 3.4.0 round 4 S5: the GitHub release notes carry the version's upgrade steps. A Dependabot bump pull
# request in a product repo shows the release notes, and the CHANGELOG is under harness/, where it does
# not look. GitHub's release body limit is 125000 characters; the notes stay well under it.
NOTES_LIMIT = 120000
NOTES_SECTIONS = ("Breaking changes", "Upgrading from")
_REL_LINK = re.compile(r"\]\((?!https?://|mailto:)([^)\s]*)\)")


def changelog_section(changelog: str, version: str) -> list[str] | None:
    """The lines of '## <version> ...' up to the next '## ' heading (heading excluded), or None."""
    lines = changelog.splitlines()
    start = next((i for i, l in enumerate(lines) if l == f"## {version}" or l.startswith(f"## {version} ")), None)
    if start is None:
        return None
    end = next((i for i in range(start + 1, len(lines)) if lines[i].startswith("## ")), len(lines))
    return lines[start + 1:end]


def release_notes(changelog: str, version: str, repo: str) -> str:
    """Markdown for the release body: the entry's lead paragraphs, then its "Breaking changes" and
    "Upgrading from ..." sections whole, links made absolute at the tag, and a link to the full entry."""
    body = changelog_section(changelog, version)
    if body is None:
        raise ValueError(f"harness/CHANGELOG.md has no '## {version}' heading")
    base = f"https://github.com/{repo}/blob/v{version}/harness/"
    full = f"{base}CHANGELOG.md"

    def absolute(m: re.Match) -> str:
        target = m.group(1)
        if target.startswith("#"):
            return f"]({full}{target})"
        path, _, anchor = target.partition("#")
        norm = os.path.normpath("harness/" + path).replace(os.sep, "/")
        return f"](https://github.com/{repo}/blob/v{version}/{norm}{'#' + anchor if anchor else ''})"

    first_sub = next((i for i, l in enumerate(body) if l.startswith("### ")), len(body))
    lead = "\n".join(body[:first_sub]).strip("\n").splitlines()
    parts: list[list[str]] = []
    cur: list[str] | None = None
    for line in body[first_sub:]:
        if line.startswith("### "):
            cur = [line] if line[4:].startswith(NOTES_SECTIONS) else None
            if cur is not None:
                parts.append(cur)
        elif cur is not None:
            cur.append(line)
    out = [f"Upgrade steps and breaking changes of v{version}, from harness/CHANGELOG.md at the tag. "
           f"The whole entry: {full}", ""]
    out += lead
    if parts:
        for p in parts:
            out += ["", *p]
    else:
        out += ["", "No breaking changes and no upgrade steps are listed for this version."]
    text = _REL_LINK.sub(absolute, "\n".join(out).strip("\n")) + "\n"
    if len(text) > NOTES_LIMIT:
        cut = text.rfind("\n", 0, NOTES_LIMIT - 300)
        text = text[:cut] + f"\n\n(Cut here to fit a GitHub release. The rest: {full})\n"
    return text


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="harnesslib.releasecheck")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("preflight", help="step 1: the main commit may be released as this version")
    p.add_argument("--version", required=True); p.add_argument("--sha", required=True)
    p.add_argument("--branch", default=MAIN, help="the branch the release run is on (a beta may come from a gate branch)")
    p.add_argument("--gate-branches", default="", help="HARNESS_GATE_BRANCHES (the repo variable); unset means main")
    v = sub.add_parser("verify", help="step 3 (and anyone): the vX.Y.Z tag is main plus the pins of an attested image")
    v.add_argument("tag")
    v.add_argument("--artifact-dir", help="keep the build run's artifact (image reference, SBOM) in this folder")
    v.add_argument("--output", help="append ref=<pinned image> to this file ($GITHUB_OUTPUT) when every check passes")
    v.add_argument("--branch", help="the branch of the released commit (default: main, or for a beta the branch its "
                                    "release build ran on)")
    c = sub.add_parser("config", help="print attestation=... and reason=... for $GITHUB_OUTPUT")
    t = sub.add_parser("tag-image", help="the build's last step: add :<version> to the checked digest")
    t.add_argument("--version", required=True); t.add_argument("--digest", required=True)
    t.add_argument("--repo", required=True, help="OWNER/REPO of the harness (the image is ghcr.io/<repo>)")
    t.add_argument("--summary", help="append a markdown table to this file ($GITHUB_STEP_SUMMARY)")
    n = sub.add_parser("notes", help="publish: the release notes (upgrade steps, breaking changes) from the CHANGELOG at the tag")
    n.add_argument("--version", required=True)
    n.add_argument("--repo", required=True, help="OWNER/REPO of the harness (for absolute links)")
    for s in (p, v, c, n):
        s.add_argument("--git", default=".", help="a clone with main's full history and the tags")
    for s in (p, v):
        s.add_argument("--repo", required=True, help="OWNER/REPO of the harness")
        s.add_argument("--main-ref", default="refs/remotes/origin/main")
        s.add_argument("--summary", help="append a markdown table to this file ($GITHUB_STEP_SUMMARY)")
    a = ap.parse_args(argv)
    git = Git(Path(getattr(a, "git", ".")))
    if a.cmd == "config":
        try:
            cfg = parse_config(git.show("HEAD", CONFIG_PATH))
        except ValueError as exc:
            print(f"::error::{exc}", file=sys.stderr)
            return 1
        print(f"attestation={cfg.attestation}")
        print(f"reason={cfg.reason}")
        return 0
    if not REPO.match(a.repo):
        print(f"--repo must be OWNER/REPO, not {a.repo!r}", file=sys.stderr)
        return 2
    if a.cmd == "notes":
        sha = git.commit(f"refs/tags/v{a.version}")
        log = git.show(sha, "harness/CHANGELOG.md") if sha else None
        if log is None:
            print(f"::error::no harness/CHANGELOG.md at tag v{a.version}", file=sys.stderr)
            return 1
        try:
            sys.stdout.write(release_notes(log, a.version, a.repo))
        except ValueError as exc:
            print(f"::error::{exc}", file=sys.stderr)
            return 1
        return 0
    if a.cmd == "tag-image":
        try:
            registry = LiveRegistry(a.repo)
        except (RuntimeError, OSError, ValueError) as exc:
            rows = [Row("version tag", ERROR, f"could not log in to ghcr.io: {exc}")]
        else:
            rows = [tag_image(registry, a.repo, a.digest, a.version)]
        title = f"Version tag {a.version}"
    elif a.cmd == "preflight":
        if not SHA.match(a.sha):
            print("--sha must be a full commit SHA", file=sys.stderr)
            return 2
        main_ref = a.main_ref if a.branch == MAIN else branch_ref(a.branch)
        rows = preflight(git, live_gh_get, live_head, a.repo, a.sha, a.version, main_ref, a.branch, a.gate_branches)
        title = f"Release preflight {a.version} ({a.sha[:12]})"
    else:
        rows, ref = verify(git, live_gh_get, live_download(a.repo, Path(a.artifact_dir) if a.artifact_dir else None),
                           live_run, a.repo, a.tag, a.main_ref, release_asset=live_release_asset(a.repo), branch=a.branch)
        title = f"Release check {a.tag}"
        if a.output and exit_code(rows) == 0:
            cfg = parse_config(git.show(git.commit(f"refs/tags/{a.tag}") or "", CONFIG_PATH))   # as verify read it
            with open(a.output, "a", encoding="utf-8") as fh:
                fh.write(f"ref={ref}\nattestation={cfg.attestation}\nreason={cfg.reason}\n")
    print(render(rows))
    if a.summary:
        with open(a.summary, "a", encoding="utf-8") as fh:
            fh.write(markdown(rows, title))
    code = exit_code(rows)
    print(f"{title}: {'OK' if code == 0 else 'NOT OK'}")
    return code


if __name__ == "__main__":
    sys.exit(main())
