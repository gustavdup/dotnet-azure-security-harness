"""The harness pin check (4.0.0-beta.5, FR12-3): a pull request may not move a harness pin back to an
older release.

Why a check of its own: a `pull_request` run takes the workflow file from the pull request's head, so a
pull request that pins the gate caller back to an older harness release is judged by that older
release's whole gate, its WF-01 included. Tags are permanent, so every hole a later release fixed
would be open again for that one pull request. This check runs from the caller pin-check.yml on
`pull_request_target` (main refuses any other event): GitHub takes that workflow file, and so this
harness release, from the DEFAULT branch, which the pull request cannot change (GITHUB_SHA is its tip).
It judges the pull request's merge commit, which is what its gate runs on, and reads the workflow files
as data through the git database API (no listing cap; it never checks out or runs pull request code).
It fails when, on the merge commit:

- a harness pin is not a published release (guards.release_pin_problems), or calls the harness by a tag,
  a branch or a short commit;
- the default branch calls the harness pr-gate.yml on pull_request and the merge commit does not;
- a job other than the pin check caller has a name that could report the pin check's required check;
- (4.0.0-beta.5, companion_called) an add-on registers a companion workflow (companion-calls.d) and
  the gate caller pins a release from its first release on without calling it at the same pin with
  that release's caller part;
- (excused only by an intentional rollback) a harness pin is older, in release order, than the default
  branch's pin of the same harness workflow (guards.pin_downgrade_problems, wf-harness-downgrade), or
  the pin check caller is dropped or changed (guards.pin_check_caller_problems, wf-pin-check-caller).

An intentional rollback (guards.pin_rollback_allowed): a pull request opened by a person, with the
label harness-pin-rollback, whose latest commit someone else with write access approved. A tree GitHub
cannot list in full, a symlink or submodule where a workflow file is, or anything unreadable: exit 3.
Its check ("Harness pin check / Pin not older than the base") must be a required status check of the
default branch ruleset (harness/README.md "Installing in a product repo").

  python -m harnesslib pin-check        (in the reusable workflow pin-check.yml)
Exit 0 pass, 1 fail, 3 could not check (never a pass).
"""
from __future__ import annotations

import base64
import json
import os
import re
from pathlib import Path

import yaml

from . import guards

WORKFLOWS = ".github/workflows"


class CheckFailed(Exception):
    """Something the check needs could not be read: the check ends with exit 3, never a pass."""


def _tree(repo_get, repo: str, sha: str, what: str) -> list:
    code, body = repo_get(f"/repos/{repo}/git/trees/{sha}")
    if code != 200 or not isinstance(body, dict) or not isinstance(body.get("tree"), list):
        raise CheckFailed(f"{what} could not be read (HTTP {code})")
    if body.get("truncated"):
        raise CheckFailed(f"{what} is too large for GitHub to list in full")
    return body["tree"]


def _subtree(entries: list, name: str, what: str) -> str | None:
    for e in entries:
        if isinstance(e, dict) and e.get("path") == name:
            if e.get("type") != "tree":
                raise CheckFailed(f"{what}{name} is not a plain folder ({e.get('type')}, mode {e.get('mode')})")
            return str(e.get("sha") or "")
    return None


def workflow_files(repo_get, repo: str, sha: str) -> dict[str, str]:
    """{'.github/workflows/<name>': text} at commit `sha` of `repo`, read through the git database API
    (commit, the .github and workflows trees, the blobs): no listing cap (the contents API lists at most
    1,000 entries, so padding could hide a caller; review of #324 M1). A truncated tree, a commit that
    cannot be read, or a .yml/.yaml entry that is not a plain file (a symlink, a submodule) raises: the
    check ends ERROR, never a pass. A commit with no workflow folder gives {}."""
    code, c = repo_get(f"/repos/{repo}/git/commits/{sha}")
    tree = ((c or {}).get("tree") or {}).get("sha") if code == 200 and isinstance(c, dict) else None
    if not tree:
        raise CheckFailed(f"commit {sha[:12]} of {repo} could not be read (HTTP {code})")
    gh = _subtree(_tree(repo_get, repo, tree, f"the tree of {sha[:12]}"), ".github", "")
    if not gh:
        return {}
    wf = _subtree(_tree(repo_get, repo, gh, f".github at {sha[:12]}"), "workflows", ".github/")
    if not wf:
        return {}
    out = {}
    for e in _tree(repo_get, repo, wf, f"{WORKFLOWS} at {sha[:12]}"):
        name = str((e or {}).get("path") or "")
        if not name.lower().endswith((".yml", ".yaml")):
            continue
        path = f"{WORKFLOWS}/{name}"
        if e.get("type") != "blob" or str(e.get("mode")) not in ("100644", "100755"):
            raise CheckFailed(f"{path} at {sha[:12]} is not a plain file ({e.get('type')}, mode {e.get('mode')})")
        code, f = repo_get(f"/repos/{repo}/git/blobs/{e.get('sha')}")
        if code != 200 or not isinstance(f, dict) or f.get("encoding") != "base64":
            raise CheckFailed(f"{path} at {sha[:12]} could not be read (HTTP {code})")
        try:
            out[path] = base64.b64decode(str(f.get("content") or "")).decode("utf-8")
        except (ValueError, UnicodeDecodeError) as exc:
            raise CheckFailed(f"{path} at {sha[:12]} is not UTF-8 text ({type(exc).__name__})") from None
    return out


def _events(text: str) -> set:
    try:
        doc = yaml.safe_load(text)
    except yaml.YAMLError:
        return set()
    return guards._event_names(doc) if isinstance(doc, dict) else set()


def gate_called(files: dict[str, str], source: str) -> bool:
    """Some job of a pull_request workflow calls the harness's pr-gate.yml pinned at a commit, with no
    `if:` (a decoy on workflow_dispatch only, or `if: false`, does not count; review of #324 S5)."""
    for p, j, _s, _c in guards._harness_pins(files, source):
        if guards._called_workflow(files, p, j) != "pr-gate.yml" or "pull_request" not in _events(files[p]):
            continue
        job = ((yaml.safe_load(files[p]) or {}).get("jobs") or {}).get(j) or {}
        if "if" not in job:
            return True
    return False


def unpinned_harness_calls(files: dict[str, str], source: str) -> list:
    """A call of the harness by a tag, a branch or a short commit: neither the release check nor the
    downgrade rule can read its version (review of #324 S5)."""
    prefix = f"{source.lower()}/.github/workflows/"
    out = []
    for path, text in sorted(files.items()):
        try:
            doc = yaml.safe_load(text)
        except yaml.YAMLError:
            continue
        for jname, job in ((doc or {}).get("jobs") or {}).items() if isinstance(doc, dict) else ():
            if not isinstance(job, dict) or "uses" not in job:
                continue
            target, _, at = str(job["uses"]).strip().partition("@")
            if target.lower().startswith(prefix) and not re.fullmatch(r"[0-9a-f]{40}", at):
                out.append(guards._P("wf-harness-ref", path, f"{path}:{jname}: calls the harness at {at or 'no ref'}, "
                                     "not a release commit; pin a release commit SHA with its version comment"))
    return out


def _part_at(harness_get, source: str, sha: str, part: str) -> str:
    """A caller part (harness/<part>) of the harness release at `sha` (the release the head pins)."""
    code, body = harness_get(f"/repos/{source}/contents/harness/{part}?ref={sha}")
    if code != 200 or not isinstance(body, dict) or body.get("encoding") != "base64":
        raise CheckFailed(f"the caller part {part} of {source}@{sha[:12]} could not be read (HTTP {code})")
    try:
        return base64.b64decode(str(body.get("content") or "")).decode("utf-8")
    except (ValueError, UnicodeDecodeError) as exc:
        raise CheckFailed(f"the caller part {part} of {source}@{sha[:12]} is not UTF-8 text ({type(exc).__name__})") from None


def companion_called(files: dict[str, str], source: str, harness_get, companions=None) -> list:
    """Rule companion_called (4.0.0-beta.5): for each companion an add-on registers
    (config/companion-calls.d; none without an add-on, then this checks nothing), when a caller of its
    gate workflow on pull_request pins a release at or after the companion's `from` (release order), the
    same caller calls the companion workflow at exactly that owner/repo and sha, with the jobs of that
    release's caller part (YAML parse, comments ignored). Findings companion_not_called,
    companion_pin_differs, companion_shape. No label excuses them, the rollback label included."""
    from . import versions, wfregistry
    if companions is None:
        try:
            companions = wfregistry.load_companions()
        except wfregistry.RegistryError as exc:
            raise CheckFailed(f"a companion call fragment cannot be used: {exc}") from None
    out = []
    for comp in companions:
        floor = versions.parse_harness_version(comp.from_)
        for path, jname, sha, comment in guards._harness_pins(files, source):
            if guards._called_workflow(files, path, jname) != comp.caller or "pull_request" not in _events(files[path]):
                continue
            v = versions.parse_harness_version(str(comment or "").removeprefix("v"))
            if v is None or v < floor:
                continue
            part = _part_at(harness_get, source, sha, comp.part)
            for fid, msg in wfregistry.companion_problems(files[path], part, comp, source=source, sha=sha):
                out.append(guards._P("wf-companion-caller", path, f"{path}: {msg} ({fid}); copy the {comp.id} jobs "
                                     f"from harness/{comp.part} of v{v} (no label excuses this)"))
    return out


def caller_shape_problems(files: dict[str, str], source: str) -> list:
    """Core (review of #330, M4): a workflow that calls the harness gate holds no workflow-level key that
    changes how its jobs run (`env`, `defaults` and the like): the verdict job equals the template and
    would still exit 0 under them. No label excuses it."""
    from . import wfregistry
    out, seen = [], set()
    for path, jname, _sha, _c in guards._harness_pins(files, source):
        if path in seen or guards._called_workflow(files, path, jname) != "pr-gate.yml":
            continue
        seen.add(path)
        out += [guards._P("wf-verdict-template", path, f"{path}: {msg}")
                for msg in wfregistry.caller_shape_problems(files[path])]
    return out


TEMPLATE = "templates/caller/pr-gate.yml"


def gate_caller_problems(head: dict[str, str], base: dict[str, str], source: str, harness_get,
                         templates: bool = True) -> list:
    """Core (review of #330, N2 and S4), judged from base code the pull request cannot edit:
    - in each workflow that calls the pinned gate on pull_request, the job `harness` is that call (the
      pinned reusable workflow, no `if:`) and the `verdict` job equals the pinned release's template job
      (a plain job named `harness` whose output says pass would feed it otherwise);
    - the gate's settings-dir is the base commit's (guards.settings_dir_problems).
    No label excuses them. templates False: a pin is no release (failed already), its template is not read.
    A harness bump (review r13 C1): where the base commit's same caller file pins another release (its job
    `harness`), the verdict job of that release's template is accepted too; Dependabot moves only the pin.
    Both templates come from the harness source, never from the pull request."""
    from . import wfregistry
    out = list(guards.settings_dir_problems(guards.gate_settings_dirs(head), guards.gate_settings_dirs(base)))
    base_pins = guards.base_gate_pins(base, source)
    done = set()
    for path, jname, sha, _c in guards._harness_pins(head, source):
        if path in done or guards._called_workflow(head, path, jname) != "pr-gate.yml" \
                or "pull_request" not in _events(head[path]):
            continue
        done.add(path)
        doc = wfregistry.load(head[path])
        if doc is None:
            out.append(guards._P("wf-verdict-template", path, f"{path}: not readable YAML"))
            continue
        if wfregistry.GATE_JOB not in wfregistry.gate_call_ids(doc, "pr-gate.yml", source, sha):
            out.append(guards._P("wf-verdict-template", path, f"{path}: the job `{wfregistry.GATE_JOB}` must be the gate call "
                                 f"({source}/.github/workflows/pr-gate.yml@{sha[:12]}, no if:); the verdict jobs read its outputs"))
        if not templates:
            continue
        tpl = yaml.safe_load(_part_at(harness_get, source, sha, TEMPLATE)) or {}
        want = (tpl.get("jobs") or {}).get("verdict") if isinstance(tpl, dict) else None
        if not isinstance(want, dict):
            raise CheckFailed(f"the caller template of {source}@{sha[:12]} has no verdict job")
        have = (doc.get("jobs") or {}).get("verdict")
        if have != want:
            prior_sha = base_pins.get(path.rsplit("/", 1)[-1])
            if prior_sha and prior_sha != sha:
                ptpl = yaml.safe_load(_part_at(harness_get, source, prior_sha, TEMPLATE)) or {}
                prior = (ptpl.get("jobs") or {}).get("verdict") if isinstance(ptpl, dict) else None
                if isinstance(prior, dict) and have == prior:
                    continue
            keys = sorted(k for k in set(want) | set(have if isinstance(have, dict) else {})
                          if not isinstance(have, dict) or want.get(k) != have.get(k))
            out.append(guards._P("wf-verdict-template", path, f"{path}: the `verdict` job differs from the release "
                                 f"template ({TEMPLATE} at {sha[:12]}) in: {', '.join(map(str, keys))}; run "
                                 "install-callers --apply from that release (it writes the template's verdict job)"))
    return out


def merge_commit(repo_get, repo: str, number, head_sha: str, sleep=None, tries: int = 4) -> str:
    """The pull request's merge commit (refs/pull/N/merge), the commit its pull_request gate runs on,
    once GitHub has made it for this head (a parent is head_sha). Raises when it is not there in time
    or the pull request has conflicts (then no gate runs either)."""
    import time
    sleep = sleep or time.sleep
    for i in range(tries):
        code, pr = repo_get(f"/repos/{repo}/pulls/{number}")
        if code != 200 or not isinstance(pr, dict):
            raise CheckFailed(f"pull request #{number} could not be read (HTTP {code})")
        if pr.get("mergeable") is False:
            raise CheckFailed("the pull request has merge conflicts: resolve them (no gate runs until then)")
        sha = str(pr.get("merge_commit_sha") or "")
        if len(sha) == 40 and pr.get("mergeable") is not None:
            code, c = repo_get(f"/repos/{repo}/git/commits/{sha}")
            parents = [str((p or {}).get("sha")) for p in (c or {}).get("parents") or []] if code == 200 and isinstance(c, dict) else []
            if head_sha in parents:
                return sha
        if i + 1 < tries:
            sleep(5 * (i + 1))
    raise CheckFailed("GitHub has not made the pull request's merge commit for its latest push yet: re-run this check")


def check(event: dict, repo: str, base_sha: str, source: str, repo_get, harness_get,
          agent_logins: list | None = None, sleep=None) -> tuple[int, list[str]]:
    """(exit code, lines to show). repo_get reads this repo, harness_get the harness source's releases.
    base_sha: the default branch tip (GITHUB_SHA of a pull_request_target run). The pull request is
    judged on its merge commit, which is what its gate runs on: a branch that only lags behind an
    upgrade on the default branch is no downgrade (review of #324 S6)."""
    pr = (event or {}).get("pull_request")
    if not isinstance(pr, dict):
        return 3, ["the event has no pull_request: the pin check runs on pull_request_target only"]
    head_sha = str((pr.get("head") or {}).get("sha") or "")
    if len(head_sha) != 40 or len(base_sha or "") != 40:
        return 3, ["the pull request's head commit or the default branch tip is missing"]
    if not source or source.startswith("unknown"):
        return 3, ["the harness source is unknown (no SOURCE in the harness image): call a harness release"]
    try:
        merged = merge_commit(repo_get, repo, pr.get("number"), head_sha, sleep)
        head = workflow_files(repo_get, repo, merged)
        base = workflow_files(repo_get, repo, base_sha)
        problems = guards.release_pin_problems(head, source, harness_get)
    except (CheckFailed, guards.ReleaseLookupFailed) as exc:
        return 3, [f"could not check: {exc}"]
    # Never excused: a pin with no readable version, the gate dropped, a job posing as this check.
    hard = list(problems) + unpinned_harness_calls(head, source) + caller_shape_problems(head, source)
    try:
        hard += companion_called(head, source, harness_get)
        hard += gate_caller_problems(head, base, source, harness_get, templates=not problems)
    except CheckFailed as exc:
        return 3, [f"could not check: {exc}"]
    if gate_called(base, source) and not gate_called(head, source):
        hard.append(guards._P("wf-harness-missing", WORKFLOWS, f"{WORKFLOWS}: the default branch calls {source}'s "
                              "pr-gate.yml on pull_request and this pull request no longer does"))
    caller = guards.pin_check_caller_problems(head, source, require=_has_pin_check(base, source))
    hard += [p for p in caller if "could report" in p]
    soft = guards.pin_downgrade_problems(head, base, source) + [p for p in caller if "could report" not in p]
    if not hard and not soft:
        pins = sorted({c for _p, _j, _s, c in guards._harness_pins(head, source)})
        return 0, [f"pass: no harness pin is older than the default branch's ({', '.join(pins) or 'no harness pins'})"]
    if soft and not hard:
        ok, why = guards.pin_rollback_allowed(event, repo_get, repo, agent_logins, head_sha)
        if ok:
            return 0, [f"pass (intentional rollback: {ok})"] + [f"  allowed: {p}" for p in soft]
        soft = list(soft) + [f"not an allowed rollback: {why}"]
    return 1, [f"fail: {p}" for p in hard + soft] + [
        "An older harness release would judge this pull request, or the pin check would stop. Pin the default "
        "branch's release or newer; if this branch did not change a pin, update it from the default branch "
        "(rebase or merge). An intentional rollback: a person's pull request with the label "
        f"{guards.PIN_ROLLBACK_LABEL} and an approval of its latest commit by someone else with write access, then "
        "re-run this check (harness/README.md \"Installing in a product repo\"). After an approval a person re-runs "
        "this failed check (an approval does not start it). Right after an upgrade on the default branch this can "
        "fail by mistake (GitHub updates the merge commit later): re-run it once."]


def _has_pin_check(files: dict[str, str], source: str) -> bool:
    for text in files.values():
        try:
            doc = yaml.safe_load(text)
        except yaml.YAMLError:
            continue
        if isinstance(doc, dict) and any(isinstance(j, dict) and guards._calls(j, source, guards.PIN_CHECK)
                                         for j in (doc.get("jobs") or {}).values()):
            return True
    return False


def main() -> int:
    from . import botpr, paths
    event_path = os.environ.get("GITHUB_EVENT_PATH", "")
    try:
        event = json.loads(Path(event_path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        print(f"::error title=Harness pin check::the event could not be read ({type(exc).__name__})")
        return 3
    if os.environ.get("GITHUB_EVENT_NAME", "") != "pull_request_target":
        # On pull_request GITHUB_SHA is the merge commit, which already holds the head's pins, and the
        # caller is the head's own (review of #324 M2): never a pass.
        print("::error title=Harness pin check::runs on pull_request_target only (the caller file and its pin come "
              "from the default branch); keep harness/templates/caller/pin-check.yml as it is")
        return 3
    repo = os.environ.get("GITHUB_REPOSITORY", "").strip()
    source = "" if paths.is_central() else paths.source()
    code, lines = check(event, repo, os.environ.get("GITHUB_SHA", "").strip(), source,
                        guards._release_lookup(harness=False), guards._release_lookup(),
                        botpr.parse_agent_logins(os.environ.get("HARNESS_AGENT_LOGINS", "") + " " + os.environ.get("HARNESS_FULL_DRAFT_AUTHORS", "")))
    level = {0: "notice", 1: "error", 3: "error"}[code]
    # File names and version comments come from the pull request: one line each, no workflow command.
    lines = [ln.replace("%", "%25").replace("\r", " ").replace("\n", " ") for ln in lines]
    for ln in lines:
        print(f"::{level} title=Harness pin check::{ln}" if not ln.startswith("  ") else ln)
    summary = os.environ.get("GITHUB_STEP_SUMMARY", "")
    if summary:
        with open(summary, "a", encoding="utf-8") as f:
            f.write("## Harness pin check\n\n" + "\n".join(f"- {ln.strip()}" for ln in lines) + "\n")
    return code
