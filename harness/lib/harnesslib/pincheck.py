"""The harness pin check (4.0.0-beta.5, FR12-3): a pull request may not move a harness pin back to an
older release.

Why a check of its own: a `pull_request` run takes the workflow file from the pull request's head, so a
pull request that pins the gate caller back to an older harness release is judged by that older
release's whole gate, its WF-01 included. Tags are permanent, so every hole a later release fixed
would be open again for that one pull request. This check runs from the caller pin-check.yml on
`pull_request_target`: GitHub takes that workflow file, and so this harness release, from the BASE
branch, which the pull request cannot change. It reads the head's workflow files as data through the
contents API (it never checks out or runs pull request code) and fails when:

- a head harness pin is not a published release (guards.release_pin_problems: the version comment,
  the tag on that exact commit, a published GitHub release), so its version cannot be trusted;
- a head harness pin is older, in release order, than the base branch's pin of the same harness
  workflow (guards.pin_downgrade_problems, rule wf-harness-downgrade);
- the base calls the harness pr-gate.yml at a release and the head no longer does;

unless the rollback is intentional (guards.pin_rollback_allowed): the pull request is opened by a
person, carries the label harness-pin-rollback, and whoever added that label last has write access
or more. Its check ("Harness pin check / Pin not older than the base") must be a required status
check of the default branch ruleset (harness/README.md "Installing in a product repo").

  python -m harnesslib pin-check        (in the reusable workflow pin-check.yml)
Exit 0 pass, 1 fail, 3 could not check (never a pass).
"""
from __future__ import annotations

import base64
import json
import os
import urllib.parse
from pathlib import Path

from . import guards

WORKFLOWS = ".github/workflows"


class CheckFailed(Exception):
    """Something the check needs could not be read: the check ends with exit 3, never a pass."""


def workflow_files(repo_get, repo: str, sha: str) -> dict[str, str]:
    """{'.github/workflows/<name>': text} at commit `sha` of `repo`, read through the contents API.
    A commit that cannot be read raises; a commit with no workflow folder gives {}."""
    code, _ = repo_get(f"/repos/{repo}/commits/{sha}")
    if code != 200:
        raise CheckFailed(f"commit {sha[:12]} of {repo} could not be read (HTTP {code})")
    code, body = repo_get(f"/repos/{repo}/contents/{WORKFLOWS}?ref={sha}")
    if code == 404:
        return {}
    if code != 200 or not isinstance(body, list):
        raise CheckFailed(f"{WORKFLOWS} at {sha[:12]} could not be listed (HTTP {code})")
    out = {}
    for item in body:
        if not isinstance(item, dict) or item.get("type") != "file":
            continue
        name = str(item.get("name") or "")
        if not name.lower().endswith((".yml", ".yaml")):
            continue
        path = f"{WORKFLOWS}/{name}"
        code, f = repo_get(f"/repos/{repo}/contents/{urllib.parse.quote(path)}?ref={sha}")
        if code != 200 or not isinstance(f, dict) or f.get("encoding") != "base64":
            raise CheckFailed(f"{path} at {sha[:12]} could not be read (HTTP {code})")
        try:
            out[path] = base64.b64decode(str(f.get("content") or "")).decode("utf-8")
        except (ValueError, UnicodeDecodeError) as exc:
            raise CheckFailed(f"{path} at {sha[:12]} is not UTF-8 text ({type(exc).__name__})") from None
    return out


def gate_called(files: dict[str, str], source: str) -> bool:
    """Some job calls the harness's pr-gate.yml pinned at a commit."""
    return any(guards._called_workflow(files, p, j) == "pr-gate.yml" for p, j, _s, _c in guards._harness_pins(files, source))


def check(event: dict, repo: str, base_sha: str, source: str, repo_get, harness_get,
          agent_logins: list | None = None) -> tuple[int, list[str]]:
    """(exit code, lines to show). repo_get reads this repo, harness_get the harness source's releases."""
    pr = (event or {}).get("pull_request")
    if not isinstance(pr, dict):
        return 3, ["the event has no pull_request: the pin check runs on pull_request_target only"]
    head_sha = str((pr.get("head") or {}).get("sha") or "")
    base_sha = base_sha or str((pr.get("base") or {}).get("sha") or "")
    if len(head_sha) != 40 or len(base_sha) != 40:
        return 3, ["the pull request's head or base commit is missing from the event"]
    if not source or source.startswith("unknown"):
        return 3, ["the harness source is unknown (no SOURCE in the harness image): call a harness release"]
    try:
        head = workflow_files(repo_get, repo, head_sha)
        base = workflow_files(repo_get, repo, base_sha)
        problems = guards.release_pin_problems(head, source, harness_get)
    except (CheckFailed, guards.ReleaseLookupFailed) as exc:
        return 3, [f"could not check: {exc}"]
    problems += guards.pin_downgrade_problems(head, base, source)
    # Moving off the harness gate altogether is no way round it: the base calls pr-gate.yml at a release,
    # so the head must too (never excused by the rollback label).
    if gate_called(base, source) and not gate_called(head, source):
        problems.append(guards._P("wf-harness-missing", WORKFLOWS, f"{WORKFLOWS}: the base branch calls {source}'s "
                                  "pr-gate.yml at a release and this pull request no longer does"))
    if not problems:
        pins = sorted({c for _p, _j, _s, c in guards._harness_pins(head, source)})
        return 0, [f"pass: no harness pin of the head is older than the base's ({', '.join(pins) or 'no harness pins'})"]
    if all(getattr(p, "rule", "") == "wf-harness-downgrade" for p in problems):
        ok, why = guards.pin_rollback_allowed(event, repo_get, repo, agent_logins)
        if ok:
            return 0, [f"pass (intentional rollback: {ok})"] + [f"  allowed: {p}" for p in problems]
        problems = list(problems) + [f"not an allowed rollback: {why}"]
    return 1, [f"fail: {p}" for p in problems] + [
        "An older harness release would judge this pull request. Pin the base branch's release or newer. "
        f"An intentional rollback: a person's pull request with the label {guards.PIN_ROLLBACK_LABEL}, "
        "added by someone with write access (harness/README.md \"Installing in a product repo\")."]


def main() -> int:
    from . import botpr, paths
    event_path = os.environ.get("GITHUB_EVENT_PATH", "")
    try:
        event = json.loads(Path(event_path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        print(f"::error title=Harness pin check::the event could not be read ({type(exc).__name__})")
        return 3
    repo = os.environ.get("GITHUB_REPOSITORY", "").strip()
    source = "" if paths.is_central() else paths.source()
    code, lines = check(event, repo, os.environ.get("GITHUB_SHA", "").strip(), source,
                        guards._release_lookup(harness=False), guards._release_lookup(),
                        botpr.parse_agent_logins(os.environ.get("HARNESS_AGENT_LOGINS", "")))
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
