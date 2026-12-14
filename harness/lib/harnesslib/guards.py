"""Small static guards that no off-the-shelf scanner covers.

- bicep_basic_auth (PR-07-BASICAUTH): every App Service and Function App (Microsoft.Web/sites)
  in infra/ must declare basicPublishingCredentialsPolicies `scm` and `ftp` with allow: false.
  A deploy with a publish profile (basic auth) may not show a caller identity in the Activity
  Log, so the Azure alert rule for deploys outside the pipeline could miss it (Verify).
- workflow_hardening (WF-01, harness/README.md#response-cards, gate-drift): top-level `permissions: {}`, no pull_request_target,
  third-party actions pinned to a full commit SHA, checkout with persist-credentials: false,
  timeouts on every job, no secrets referenced in jobs that run on pull_request.
"""
from __future__ import annotations

import re
from pathlib import Path

import yaml

from .scanners import Outcome

_PROBLEM = re.compile(r"^(?P<file>[^:\s]+)(?::(?P<line>\d+))?[: ]\s*(?P<msg>.*)$")


def _findings(problems: list[str]) -> list[dict]:
    """File and line (when the problem text starts with path:line) for annotations."""
    out = []
    for p in problems:
        m = _PROBLEM.match(p)
        out.append({"file": m.group("file"), "line": int(m.group("line")) if m.group("line") else None, "message": m.group("msg")}
                   if m else {"file": None, "line": None, "message": p})
    return out


_RES = re.compile(r"^\s*resource\s+(\w+)\s+'([^'@]+)@[^']*'\s*(?:existing\s*)?=\s*(?:if\s*\([^)]*\)\s*)?\{", re.M)


def _blocks(text: str):
    for m in _RES.finditer(text):
        i, depth = m.end() - 1, 0
        for j in range(i, len(text)):
            if text[j] == "{":
                depth += 1
            elif text[j] == "}":
                depth -= 1
                if depth == 0:
                    yield m.group(1), m.group(2), text[i:j + 1], text.count("\n", 0, m.start()) + 1
                    break


def bicep_basic_auth(files: dict[str, str]) -> Outcome:
    sites: dict[str, tuple[str, int]] = {}
    policies: dict[tuple[str, str], bool] = {}
    problems = []
    for path, text in files.items():
        for sym, rtype, body, line in _blocks(text):
            if rtype.lower() == "microsoft.web/sites":
                sites[sym] = (path, line)
                for nm in ("scm", "ftp"):  # nested child declared inside the site body
                    nested = re.search(r"resource\s+\w+\s+'basicPublishingCredentialsPolicies@[^']*'\s*=\s*\{[^}]*name:\s*'" + nm + r"'[^}]*\}", body, re.S)
                    if nested:
                        policies[(sym, nm)] = bool(re.search(r"allow:\s*false", nested.group(0)))
            elif rtype.lower() == "microsoft.web/sites/basicpublishingcredentialspolicies":
                parent = re.search(r"parent:\s*(\w+)", body)
                name = re.search(r"name:\s*'(\w+)'", body)
                allow_false = bool(re.search(r"allow:\s*false", body))
                if parent and name:
                    policies[(parent.group(1), name.group(1).lower())] = allow_false
                if not allow_false:
                    problems.append(f"{path}:{line} {sym}: basic publishing is not disabled (allow must be false)")
    for sym, (path, line) in sorted(sites.items()):
        for nm in ("scm", "ftp"):
            state = policies.get((sym, nm))
            if state is None:
                problems.append(f"{path}:{line} {sym}: no basicPublishingCredentialsPolicies '{nm}' with allow: false")
            elif state is False and not any(p.endswith(f"{sym}: basic publishing is not disabled (allow must be false)") for p in problems):
                problems.append(f"{path}:{line} {sym}: '{nm}' basic publishing is allowed")
    total = max(1, 2 * len(sites))
    if problems:
        return Outcome("FAIL", "basic_auth_publishing_enabled", max(0, total - len(problems)), total,
                       new_findings=len(problems), detail="; ".join(problems[:6]), findings=_findings(problems))
    return Outcome("PASS", "ok" if sites else "no_web_sites_in_infra", total, total)


# --------------------------------------------------------------------------- WF-01

_SHA = re.compile(r"^[^@\s]+@[0-9a-f]{40}$")
_SECRET = re.compile(r"\$\{\{\s*secrets\.(?!GITHUB_TOKEN\b)")
# A job `if` that keeps the job off pull_request events.
_NOT_PR = re.compile(r"event_name\s*==\s*'(push|schedule|workflow_dispatch)'|event_name\s*!=\s*'pull_request'")


def _on(doc: dict):
    # PyYAML reads the bare key `on` as True.
    return doc.get("on", doc.get(True))


def workflow_hardening(files: dict[str, str], allowed_owners: tuple = ("actions", "github")) -> Outcome:
    problems: list[str] = []
    for path, text in sorted(files.items()):
        try:
            doc = yaml.safe_load(text)
        except yaml.YAMLError as exc:
            problems.append(f"{path}: not valid YAML ({str(exc)[:80]})")
            continue
        if not isinstance(doc, dict):
            continue
        on = _on(doc)
        events = set(on) if isinstance(on, (dict, list)) else {on} if isinstance(on, str) else set()
        if "pull_request_target" in events:
            problems.append(f"{path}: uses pull_request_target")
        if doc.get("permissions", None) != {}:
            problems.append(f"{path}: top-level permissions must be {{}}")
        on_pr = "pull_request" in events
        for jname, job in (doc.get("jobs") or {}).items():
            if not isinstance(job, dict):
                continue
            if "uses" in job:  # reusable workflow call
                ref = str(job["uses"])
                if not ref.startswith("./") and not _SHA.match(ref):
                    problems.append(f"{path}:{jname}: reusable workflow not pinned to a commit SHA")
                continue
            if "timeout-minutes" not in job:
                problems.append(f"{path}:{jname}: no timeout-minutes")
            runs_on = str(job.get("runs-on", ""))
            if on_pr and ("self-hosted" in runs_on or "vnet" in runs_on.lower()):
                problems.append(f"{path}:{jname}: a pull_request workflow must not use a self-hosted or VNet runner")
            job_text = yaml.safe_dump(job)
            if on_pr and _SECRET.search(job_text) and not _NOT_PR.search(str(job.get("if", ""))):
                # A job that can run on pull_request must not read secrets, unless its `if`
                # excludes pull_request events explicitly.
                problems.append(f"{path}:{jname}: references secrets but can run on pull_request")
            for step in job.get("steps") or []:
                uses = str(step.get("uses", "")) if isinstance(step, dict) else ""
                if not uses or uses.startswith("./") or uses.startswith("docker://"):
                    if uses.startswith("docker://") and "@sha256:" not in uses:
                        problems.append(f"{path}:{jname}: docker action {uses} not pinned by digest")
                    continue
                if not _SHA.match(uses.split()[0]):
                    problems.append(f"{path}:{jname}: {uses} is not pinned to a full commit SHA")
                if uses.startswith("actions/checkout@") and (step.get("with") or {}).get("persist-credentials") is not False:
                    problems.append(f"{path}:{jname}: actions/checkout without persist-credentials: false")
    n = max(1, len(files))
    if problems:
        return Outcome("FAIL", "workflow_hardening", 0, n, new_findings=len(problems), detail="; ".join(problems[:8]),
                       findings=_findings(problems))
    return Outcome("PASS", "ok", n, n)


def read_tree(root: Path, pattern: str) -> dict[str, str]:
    return {str(p.relative_to(root)): p.read_text(encoding="utf-8", errors="replace") for p in sorted(Path(root).glob(pattern))}


def with_dependabot_sync(o: Outcome, problems: list[str]) -> Outcome:
    """WF-01 also fails when .github/dependabot.yml does not follow harness/config/updates.yml
    (jobs, schedule, groups): Dependabot reads only dependabot.yml, so the team changes the schedule
    in updates.yml and the gate says what to copy across."""
    if not problems:
        return o
    found = [{"file": ".github/dependabot.yml", "line": None, "message": p} for p in problems]
    detail = "; ".join(problems[:4]) + (f"; {o.detail}" if o.status == "FAIL" and o.detail else "")
    return Outcome("FAIL", "workflow_hardening+dependabot_config_drift" if o.status == "FAIL" else "dependabot_config_drift", o.passed, o.total + 1,
                   new_findings=(o.new_findings if o.status == "FAIL" else 0) + len(problems), detail=detail[:900],
                   findings=list(o.findings) + found)
