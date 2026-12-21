"""Small static guards that no off-the-shelf scanner covers.

- bicep_basic_auth (PR-07-BASICAUTH): every App Service and Function App (Microsoft.Web/sites)
  in infra/ must declare basicPublishingCredentialsPolicies `scm` and `ftp` with allow: false.
  A deploy with a publish profile (basic auth) may not show a caller identity in the Activity
  Log, so the Azure alert rule for deploys outside the pipeline could miss it (Verify).
- workflow_hardening (harness/README.md#response-cards, gate-drift), split by rule (split_workflow_outcome):
  WF-01 "gate integrity" (locked, always blocks): the verdict job, the harness source and pin, no
  pull_request_target, no secrets or self-hosted runners on pull_request, readable YAML;
  WF-02 "workflow hygiene" (new findings block, a dated baseline may hold existing ones):
  top-level `permissions: {}`, actions and reusable workflows pinned to a full commit SHA, docker
  actions by digest, checkout with persist-credentials: false, timeouts on every job, and
  .github/dependabot.yml following updates.yml.
"""
from __future__ import annotations

import re
from pathlib import Path

import yaml

from .scanners import Outcome

_PROBLEM = re.compile(r"^(?P<file>[^:\s]+)(?::(?P<line>\d+))?[: ]\s*(?P<msg>.*)$")


class Problem(str):
    """A workflow problem whose rule id and file are set where it is found, never read back from its
    text (a file name can hold any text, so matching on the message could relabel a problem)."""
    rule: str
    file: str | None

    def __new__(cls, rule: str, file: str | None, text: str):
        o = super().__new__(cls, text)
        o.rule, o.file = rule, file
        return o


def _P(rule: str, file: str | None, text: str) -> Problem:
    return Problem(rule, file, text)


def _findings(problems: list[str]) -> list[dict]:
    """File and line (when the problem text starts with path:line) for annotations. A Problem
    carries its own file and rule; plain text is parsed for display only and has no rule."""
    out = []
    for p in problems:
        if isinstance(p, Problem):
            msg = str(p)
            if p.file and msg.startswith(p.file + ":"):
                msg = msg[len(p.file) + 1:].lstrip()
            out.append({"file": p.file, "line": None, "message": msg, "rule": p.rule})
            continue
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


# A web app or a deployment slot (3.3.0 final fix B-05): a slot swap puts the slot's settings into
# production, so a slot needs the two policies too. A slot declared inside a site's body ('slots@')
# is counted but never parsed, so it ends as not understood, never as covered by the site's policies.
_SITE_DECL = re.compile(r"'(?:microsoft\.web/sites(?:/slots)?|slots)@", re.I)
_SITE_TYPES = ("microsoft.web/sites", "microsoft.web/sites/slots")
_POLICY_TYPES = ("microsoft.web/sites/basicpublishingcredentialspolicies",
                 "microsoft.web/sites/slots/basicpublishingcredentialspolicies")
_SITE_MODULE = re.compile(r"^\s*module\s+\w+\s+'[^']*web/site[^'/]*(?::|@|')", re.I | re.M)


def _sites_not_understood(files: dict[str, str], sites: dict[str, tuple[str, int]]) -> list[str]:
    """Files that declare more web apps than the guard parsed, or use a web site module."""
    out = []
    for path, text in sorted(files.items()):
        parsed = sum(1 for p, _ in sites.values() if p == path)
        declared = len(_SITE_DECL.findall(text))
        if declared > parsed:
            out.append(f"{path}: {declared} Microsoft.Web/sites or slots declarations, {parsed} read (a loop, a condition or "
                       "a nested slot the guard does not follow)")
        for m in _SITE_MODULE.finditer(text):
            out.append(f"{path}:{text.count(chr(10), 0, m.start()) + 1}: a web site module ({m.group(0).strip()[:80]}); the guard cannot see its settings")
    return out


def bicep_basic_auth(files: dict[str, str]) -> Outcome:
    sites: dict[str, tuple[str, int]] = {}
    policies: dict[tuple[str, str], bool] = {}
    problems = []
    for path, text in files.items():
        for sym, rtype, body, line in _blocks(text):
            if rtype.lower() in _SITE_TYPES:
                sites[sym] = (path, line)
                for nm in ("scm", "ftp"):  # nested child declared inside the site body
                    nested = re.search(r"resource\s+\w+\s+'basicPublishingCredentialsPolicies@[^']*'\s*=\s*\{[^}]*name:\s*'" + nm + r"'[^}]*\}", body, re.S)
                    if nested:
                        policies[(sym, nm)] = bool(re.search(r"allow:\s*false", nested.group(0)))
            elif rtype.lower() in _POLICY_TYPES:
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
    unclear = _sites_not_understood(files, sites)
    if unclear and not problems:
        # A web app this guard cannot read (a loop, a nested condition, a registry module) is not
        # "no web sites" (3.3.0 fix M32).
        return Outcome("ERROR", "sites_not_understood", 0, total, detail="; ".join(unclear[:6]))
    if unclear:
        problems += [f"{u} (not understood: declare the site as a plain resource with its two policies)" for u in unclear]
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


HARNESS_WORKFLOWS = ("pr-gate.yml", "nightly-estate.yml", "advisory-watch.yml", "codeql.yml", "dependabot-auto-merge.yml",
                     "full-scan.yml")
HARNESS_INPUTS = ("settings-dir", "harness-image")


def _is_harness_call(ref: str, job: dict, source: str) -> bool:
    """A job that calls the harness: the approved source, a harness workflow file from any repo,
    or a call that passes the harness's inputs. Other reusable workflows (the product's own, or a
    third party's pinned by SHA) are none of WF-01's source rule's business."""
    target = ref.partition("@")[0].lower()
    if target.startswith(f"{source.lower()}/"):
        return True
    if ref.startswith("./"):
        return bool(set(job.get("with") or {}) & set(HARNESS_INPUTS))
    return target.rsplit("/", 1)[-1] in HARNESS_WORKFLOWS or bool(set(job.get("with") or {}) & set(HARNESS_INPUTS))


_EXPR = re.compile(r"\$\{\{.*?\}\}", re.S)


# The required check is the caller's `verdict` job, shown as "Final verdict" (3.3). Both names are
# reserved: "Final verdict" is what the ruleset requires, and the old `verdict` must not come back.
REQUIRED_CHECK = "Final verdict"
RESERVED_NAMES = ("verdict", "final verdict")


def _norm_name(name) -> str:
    return " ".join(str(name).split()).lower()


def _is_verdict(jname, job: dict) -> bool:
    return str(jname).lower() == "verdict" or _norm_name(job.get("name", "")) in RESERVED_NAMES


def _name_could_be_verdict(job: dict) -> bool:
    """A job `name:` with an expression (`${{ format('Final {0}','verdict') }}`, `${{ matrix.n }}`)
    that could render as a reserved name ("Final verdict" or `verdict`): its literal text, in order,
    fits into the name with the expressions filling the gaps (they can render to anything).
    `Build ${{ matrix.os }}` cannot; `Final ${{ x }}`, `ver${{ x }}` and a bare `${{ matrix.n }}`
    can. Such a job could report the required check, so WF-01 refuses it."""
    name = " ".join(str(job.get("name", "")).split())
    if "${{" not in name:
        return False
    parts = _EXPR.split(name)
    if len(parts) == 1:          # "${{" without a closing "}}": not an expression GitHub renders; refuse
        return True
    pattern = r".*".join(r"\s*".join(re.escape(w) for w in x.split(" ")) for x in parts)
    return any(re.fullmatch(pattern, n, re.I) is not None for n in RESERVED_NAMES)


def _expression_verdict_problem(path: str, jname, job: dict) -> list[str]:
    if _name_could_be_verdict(job):
        return [_P("wf-verdict-name-expression", path, f"{path}:{jname}: job name {str(job.get('name')).strip()!r} is an "
                   f"expression that could render as 'Final verdict' (the required check); give it a literal name")]
    return []


def _event_names(doc: dict) -> set:
    on = _on(doc)
    return set(on) if isinstance(on, (dict, list)) else {on} if isinstance(on, str) else set()


def _norm(v):
    return [v] if isinstance(v, str) else list(v or [])


def harness_source_problems(files: dict[str, str], source: str, verdict_template: dict | None = None) -> list[str]:
    """A product repo's run (the harness came from a released image of `source`): every call to the
    harness must be the harness at `source`, pinned to a full commit SHA (a release), and the pull
    request gate must be one of them. A branch, a tag or another repo is refused: it would run
    harness code nobody released or reviewed.

    The required check "Final verdict": exactly one job may have job id `verdict` or the name
    "Final verdict" (or the old name `verdict`) in the workflows that run on events, and it must
    be the caller's verdict job, shaped like the template (needs the gate call, if: always(), reads
    its verdict output, fails unless it is pass, no continue-on-error). A pull request can still
    edit its own caller; CODEOWNERS on .github/ is what keeps such an edit reviewed. WF-01 makes the drift visible and blocks it."""
    problems: list[str] = []
    gate_calls: list[tuple[str, str]] = []
    verdicts: list[tuple[str, str, dict]] = []
    prefix = f"{source.lower()}/.github/workflows/"
    for path, text in sorted(files.items()):
        try:
            doc = yaml.safe_load(text)
        except yaml.YAMLError:
            continue
        if not isinstance(doc, dict):
            continue
        events = _event_names(doc)
        for jname, job in (doc.get("jobs") or {}).items():
            if not isinstance(job, dict):
                continue
            if events - {"workflow_call"}:
                if _is_verdict(jname, job):
                    verdicts.append((path, str(jname), job))
                else:
                    problems += _expression_verdict_problem(path, jname, job)
            if "uses" not in job:
                continue
            ref = str(job["uses"]).strip()
            if not _is_harness_call(ref, job, source):
                continue
            if "harness-image" in (job.get("with") or {}):
                problems.append(_P("wf-harness-image", path, f"{path}:{jname}: sets harness-image; a product repo runs the image its harness release pins"))
            if ref.startswith("./"):
                problems.append(_P("wf-harness-source", path, f"{path}:{jname}: calls a local workflow ({ref}) with harness inputs; "
                                                     f"the harness must come from {source}"))
                continue
            target, _, at = ref.partition("@")
            if not target.lower().startswith(prefix):
                problems.append(_P("wf-harness-source", path, f"{path}:{jname}: calls {target}, which is not the approved harness source {source}"))
                continue
            if not re.fullmatch(r"[0-9a-f]{40}", at):
                problems.append(_P("wf-harness-ref", path, f"{path}:{jname}: calls the harness at {at or 'no ref'}, a branch or "
                                                          f"tag; pin a release commit SHA with its version comment (# vX.Y.Z)"))
                continue
            if target.lower() == prefix + "pr-gate.yml":
                gate_calls.append((path, str(jname)))
    if not gate_calls:
        problems.append(_P("wf-harness-missing", ".github/workflows",
                           f".github/workflows: no workflow calls {source}/.github/workflows/pr-gate.yml at a release commit"))
    problems += verdict_problems(gate_calls, verdicts, verdict_template)
    return problems


def verdict_problems(gate_calls: list[tuple[str, str]], verdicts: list[tuple[str, str, dict]],
                     template: dict | None) -> list[str]:
    """The one required check "Final verdict" (job id `verdict`): one job, in the gate caller's workflow, shaped like the template."""
    out = []
    if not verdicts:
        return [_P("wf-verdict-duplicate", ".github/workflows", ".github/workflows: no `verdict` job (the \"Final verdict\" check); copy it from "
                   "harness/templates/caller/pr-gate.yml (it is the required check)")]
    if len(verdicts) > 1:
        names = ", ".join(f"{p}:{j}" for p, j, _ in verdicts)
        out.append(_P("wf-verdict-duplicate", ".github/workflows", f".github/workflows: {len(verdicts)} jobs are named verdict or Final verdict "
                      f"({names}); only the gate caller's may be, or another workflow can satisfy the required check"))
    gate_files = {p: j for p, j in gate_calls}
    for path, jname, job in verdicts:
        if path not in gate_files:
            if len(verdicts) == 1:
                out.append(_P("wf-verdict-placement", path, f"{path}:{jname}: the `verdict` job is not in the workflow that calls the harness pr-gate"))
            continue
        caller = gate_files[path]
        if caller not in _norm(job.get("needs")):
            out.append(_P("wf-verdict-needs", path, f"{path}:{jname}: verdict must need the harness call ({caller})"))
        if str(job.get("if", "")).replace("${{", "").replace("}}", "").strip() != "always()":
            out.append(_P("wf-verdict-if", path, f"{path}:{jname}: verdict must have if: always() (a skipped verdict is no verdict)"))
        if "continue-on-error" in job:
            out.append(_P("wf-verdict-continue-on-error", path, f"{path}:{jname}: verdict must not set continue-on-error"))
        if f"needs.{caller}.outputs.verdict" not in yaml.safe_dump(job.get("steps") or []):
            out.append(_P("wf-verdict-output", path, f"{path}:{jname}: verdict must read needs.{caller}.outputs.verdict"))
        if template is not None:
            want = yaml.safe_load(yaml.safe_dump(template).replace("needs.harness.", f"needs.{caller}."))
            want["needs"] = [caller]
            have = dict(job)
            have["needs"] = _norm(have.get("needs"))
            if have != want:
                diff = sorted(k for k in set(want) | set(have) if want.get(k) != have.get(k))
                out.append(_P("wf-verdict-template", path, f"{path}:{jname}: verdict differs from the template job "
                              f"(harness/templates/caller/pr-gate.yml) in: {', '.join(diff)}; copy the template's verdict job"))
    return out


def other_verdict_jobs(files: dict[str, str], allowed: set[tuple[str, str]]) -> list[str]:
    """The harness repo itself: jobs named verdict in event-triggered workflows other than the allowed ones."""
    out = []
    for path, text in sorted(files.items()):
        try:
            doc = yaml.safe_load(text)
        except yaml.YAMLError:
            continue
        if not isinstance(doc, dict) or not (_event_names(doc) - {"workflow_call"}):
            continue
        for jname, job in (doc.get("jobs") or {}).items():
            if not isinstance(job, dict):
                continue
            if _is_verdict(jname, job) and (path.rsplit("/", 1)[-1], str(jname)) not in allowed:
                out.append(_P("wf-verdict-duplicate", path, f"{path}:{jname}: a job named verdict or Final verdict; only the gate's may be (the required check)"))
            elif not _is_verdict(jname, job):
                out += _expression_verdict_problem(path, jname, job)
    return out


# Scopes that let a job report a check run or a commit status, so a check named "Final verdict"
# (the required check) without a job of that name: through the API, with the job token, which
# belongs to the same GitHub Actions app the ruleset binds the check to (3.3.0 fix I2).
CHECK_WRITE_SCOPES = ("checks", "statuses")


def _check_write_scopes(perms) -> str:
    """The check-reporting scopes a permissions value grants, as text; "" when none."""
    if isinstance(perms, str) and perms.strip().lower() == "write-all":
        return "permissions: write-all"
    if isinstance(perms, dict):
        return ", ".join(f"{s}: write" for s in CHECK_WRITE_SCOPES if str(perms.get(s, "")).strip().lower() == "write")
    return ""


def _check_write_problems(path: str, jname, perms) -> list:
    what = _check_write_scopes(perms)
    if not what:
        return []
    return [_P("wf-check-write", path, f"{path}:{jname}: {what} lets the job report a check or status named "
               f"'Final verdict' (the required check) through the API; no workflow job may hold it")]


def _top_check_write_problems(path: str, perms) -> list:
    """A top-level grant is every job's grant unless the job sets its own permissions: WF-01 (locked),
    not only the baselineable WF-02 top-level hygiene finding (3.3.0 final fix B-01, R1-I1). Reported
    once per file, even when every job overrides it today (the next job added would inherit it)."""
    what = _check_write_scopes(perms)
    if not what:
        return []
    return [_P("wf-check-write", path, f"{path}: top-level {what} lets the job report a check or status named "
               f"'Final verdict' (the required check) through the API, in every job without its own permissions; "
               f"no workflow job may hold it")]


def workflow_hardening(files: dict[str, str], allowed_owners: tuple = ("actions", "github"), harness_source: str = "",
                       verdict_template: dict | None = None) -> Outcome:
    if harness_source:
        problems: list[str] = harness_source_problems(files, harness_source, verdict_template)
    else:
        # The harness repo itself: its gate caller (gate.yml) holds the one `verdict` job.
        problems = other_verdict_jobs(files, {("gate.yml", "verdict")})
    for path, text in sorted(files.items()):
        try:
            doc = yaml.safe_load(text)
        except yaml.YAMLError as exc:
            problems.append(_P("wf-yaml", path, f"{path}: not valid YAML ({str(exc)[:80]})"))
            continue
        if not isinstance(doc, dict):
            continue
        on = _on(doc)
        events = set(on) if isinstance(on, (dict, list)) else {on} if isinstance(on, str) else set()
        if "pull_request_target" in events:
            problems.append(_P("wf-pull-request-target", path, f"{path}: uses pull_request_target"))
        if doc.get("permissions", None) != {}:
            problems.append(_P("wf-top-permissions", path, f"{path}: top-level permissions must be {{}}"))
        problems += _top_check_write_problems(path, doc.get("permissions"))
        on_pr = "pull_request" in events
        for jname, job in (doc.get("jobs") or {}).items():
            if not isinstance(job, dict):
                continue
            # A job with its own permissions: that value. Without: the top-level value, reported once
            # above. Neither: the repository's default token permissions (repo-baseline keeps them at
            # read; without it they are write), which the top-level hygiene rule names.
            if "permissions" in job:
                problems += _check_write_problems(path, jname, job.get("permissions"))
            if "uses" in job:  # reusable workflow call
                ref = str(job["uses"])
                if not ref.startswith("./") and not _SHA.match(ref):
                    problems.append(_P("wf-reusable-unpinned", path, f"{path}:{jname}: reusable workflow not pinned to a commit SHA"))
                continue
            if "timeout-minutes" not in job:
                problems.append(_P("wf-timeout", path, f"{path}:{jname}: no timeout-minutes"))
            runs_on = str(job.get("runs-on", ""))
            if on_pr and ("self-hosted" in runs_on or "vnet" in runs_on.lower()):
                problems.append(_P("wf-runner", path, f"{path}:{jname}: a pull_request workflow must not use a self-hosted or VNet runner"))
            job_text = yaml.safe_dump(job)
            if on_pr and _SECRET.search(job_text) and not _NOT_PR.search(str(job.get("if", ""))):
                # A job that can run on pull_request must not read secrets, unless its `if`
                # excludes pull_request events explicitly.
                problems.append(_P("wf-secrets-on-pr", path, f"{path}:{jname}: references secrets but can run on pull_request"))
            for step in job.get("steps") or []:
                uses = str(step.get("uses", "")) if isinstance(step, dict) else ""
                if not uses or uses.startswith("./") or uses.startswith("docker://"):
                    if uses.startswith("docker://") and "@sha256:" not in uses:
                        problems.append(_P("wf-docker-unpinned", path, f"{path}:{jname}: docker action {uses} not pinned by digest"))
                    continue
                if not _SHA.match(uses.split()[0]):
                    problems.append(_P("wf-action-unpinned", path, f"{path}:{jname}: {uses} is not pinned to a full commit SHA"))
                if uses.startswith("actions/checkout@") and (step.get("with") or {}).get("persist-credentials") is not False:
                    problems.append(_P("wf-persist-credentials", path, f"{path}:{jname}: actions/checkout without persist-credentials: false"))
    n = max(1, len(files))
    if problems:
        found = _findings(problems)   # the rule comes with each Problem; a plain string has none (WF-01)
        return Outcome("FAIL", "workflow_hardening", 0, n, new_findings=len(problems), detail="; ".join(problems[:8]),
                       findings=found)
    return Outcome("PASS", "ok", n, n)


# The workflow guard's rule ids, with a phrase of their text: the list of known rules (fix-hints.yml
# `rules:` has one fix per id). The rule of a finding is set where the problem is found (Problem),
# never from its text.
WF_RULES = (
    ("wf-verdict-continue-on-error", "verdict must not set continue-on-error"),
    ("wf-verdict-template", "differs from the template job"),
    ("wf-verdict-if", "verdict must have if: always()"),
    ("wf-verdict-needs", "verdict must need the harness call"),
    ("wf-verdict-output", "verdict must read needs."),
    ("wf-verdict-duplicate", "named verdict"),
    ("wf-verdict-duplicate", "jobs are named verdict"),
    ("wf-verdict-placement", "is not in the workflow that calls the harness pr-gate"),
    ("wf-verdict-name-expression", "is an expression that could render as"),
    ("wf-pull-request-target", "uses pull_request_target"),
    ("wf-harness-ref", "calls the harness at"),
    ("wf-harness-source", "which is not the approved harness source"),
    ("wf-harness-source", "calls a local workflow"),
    ("wf-harness-image", "sets harness-image"),
    ("wf-harness-missing", "no workflow calls"),
    ("wf-top-permissions", "top-level permissions must be"),
    ("wf-check-write", "lets the job report a check or status named"),
    ("wf-reusable-unpinned", "reusable workflow not pinned"),
    ("wf-timeout", "no timeout-minutes"),
    ("wf-runner", "self-hosted or VNet runner"),
    ("wf-secrets-on-pr", "references secrets but can run on pull_request"),
    ("wf-docker-unpinned", "not pinned by digest"),
    ("wf-action-unpinned", "is not pinned to a full commit SHA"),
    ("wf-persist-credentials", "without persist-credentials: false"),
    ("wf-yaml", "not valid YAML"),
    # 3.3.1 (G8): a caller passes another settings-dir than the base commit's callers.
    ("wf-settings-dir", "settings-dir"),
    # 3.3.1 (K1): a pull request whose title, body or commits hold a GitHub skip-CI marker.
    ("wf-skip-ci-marker", "GitHub would run no workflows on the merge commit"),
)


# WF-02, workflow hygiene: rules whose problem weakens one workflow but not the gate itself. Every
# other rule, and any problem no rule matches, is WF-01 (gate integrity, locked): fail closed.
WF_HYGIENE_RULES = frozenset({"wf-timeout", "wf-top-permissions", "wf-persist-credentials", "wf-action-unpinned",
                              "wf-docker-unpinned", "wf-reusable-unpinned", "wf-dependabot-drift"})
WF_INTEGRITY_RULES = frozenset(r for r, _ in WF_RULES) - WF_HYGIENE_RULES


# A workflow path WF-02 accepts. Anything else (spaces, unusual characters) is reported as WF-01:
# an odd file name is no reason to relax a finding.
_SAFE_PATH = re.compile(r"[A-Za-z0-9._/-]+")


def wf_baseline_key(f: dict) -> str:
    """A WF-02 finding's key in the dated baseline: the problem text, which names the file, the job
    and what is wrong (an action ref, say), never a line number."""
    file = f.get("file") or ""
    msg = str(f.get("message") or "")
    return f"{file}: {msg}" if file else msg


def split_workflow_outcome(o: Outcome, baseline: set[str] | None = None) -> dict[str, Outcome]:
    """WF-01 and WF-02 from one workflow_hardening (+ dependabot sync) outcome. A WF-02 finding whose
    key is in the dated baseline (rollout.yml baselines.workflows) is backlog; WF-01 has none."""
    if o.status not in ("PASS", "FAIL"):
        return {"WF-01": o, "WF-02": Outcome(o.status, o.reason, detail=o.detail)}
    integ, hyg, backlog = [], [], []
    for f in o.findings:
        if f.get("rule") in WF_HYGIENE_RULES and _SAFE_PATH.fullmatch(str(f.get("file") or "")):
            if baseline and wf_baseline_key(f) in baseline:
                backlog.append({**f, "message": "(backlog) " + str(f.get("message", ""))})
            else:
                hyg.append(f)
        else:
            integ.append(f)
    n = max(1, o.total)

    def text(fs):
        return "; ".join(f"{x['file']}: {x['message']}" if x.get("file") else str(x.get("message")) for x in fs[:8])[:900]
    integ_reason = "skip_ci_marker" if integ and all(x.get("rule") == "wf-skip-ci-marker" for x in integ) else "workflow_integrity"
    out = {"WF-01": Outcome("FAIL", integ_reason, 0, n, new_findings=len(integ), detail=text(integ), findings=integ)
           if integ else Outcome("PASS", "ok", n, n)}
    if hyg or backlog:
        reason = "dependabot_config_drift" if all(x.get("rule") == "wf-dependabot-drift" for x in hyg + backlog) else "workflow_hygiene"
        out["WF-02"] = Outcome("FAIL", reason if hyg else "backlog_only", 0, n, new_findings=len(hyg),
                               backlog_findings=len(backlog), detail=text(hyg + backlog), findings=hyg + backlog)
    else:
        out["WF-02"] = Outcome("PASS", "ok", n, n)
    return out


def wf_baseline(o: Outcome, note: str = "") -> dict:
    """A dated-baseline file for WF-02 (rollout.yml baselines.workflows) holding today's hygiene findings."""
    keys = sorted({wf_baseline_key(f) for f in o.findings
                   if f.get("rule") in WF_HYGIENE_RULES and _SAFE_PATH.fullmatch(str(f.get("file") or ""))})
    return {"note": note or "WF-02 workflow hygiene backlog (harnesslib wf-baseline). Expiry in rollout.yml baselines.workflows.",
            "findings": keys}


# --------------------------------------------------------------------------- WF-01: the settings folder (3.3.1, G8)

DEFAULT_SETTINGS_DIR = ".harness"


def gate_settings_dirs(files: dict[str, str]) -> dict[str, str]:
    """'<file>:<job>' -> the settings-dir each job that calls the harness pr-gate passes (the
    workflow input's default, .harness, when it passes none). Unreadable files are WF-01's other rules' business."""
    out = {}
    for path, text in sorted(files.items()):
        try:
            doc = yaml.safe_load(text)
        except yaml.YAMLError:
            continue
        if not isinstance(doc, dict):
            continue
        for jname, job in (doc.get("jobs") or {}).items():
            if not isinstance(job, dict) or "uses" not in job:
                continue
            target = str(job["uses"]).partition("@")[0].rsplit("/", 1)[-1].lower()
            if target != "pr-gate.yml":
                continue
            value = (job.get("with") or {}).get("settings-dir")
            out[f"{path}:{jname}"] = str(value).strip() if value not in (None, "") else DEFAULT_SETTINGS_DIR
    return out


def settings_dir_problems(head: dict[str, str], base: dict[str, str] | None, used: str = "") -> list:
    """WF-01 wf-settings-dir: the gate's settings folder (rollout.yml, suppressions.yml, app.yml, the
    baselines) is the one the base commit's callers pass. A pull request that points the gate at
    another folder would be judged by settings nobody reviewed as such: it changes only with an
    approved repo-baseline change, merged on its own (an administrator merge). base None or empty: the
    base has no caller (the first install), nothing to compare."""
    if not base:
        return []
    allowed = sorted(set(base.values()))
    out = []
    for where, value in sorted(head.items()):
        if value not in allowed:
            path = where.rsplit(":", 1)[0]
            out.append(_P("wf-settings-dir", path, f"{where}: passes settings-dir {value!r}, the base commit passes "
                                                   f"{', '.join(map(repr, allowed))}: the gate's settings folder changes only "
                                                   "in a pull request of its own, merged by an administrator"))
    if used and used not in allowed and not any(v == used for v in head.values()):
        out.append(_P("wf-settings-dir", None, f"this run reads settings-dir {used!r}, the base commit's callers pass "
                                               f"{', '.join(map(repr, allowed))}"))
    return out


# --------------------------------------------------------------------------- WF-01: skip-CI markers (3.3.1, K1)

# GitHub starts no push or pull_request workflow for a commit whose message holds one of these
# (GitHub docs, "Skipping workflow runs"); the skip-checks trailer skips the checks. A squash or
# merge commit's message is built from the pull request's title, body and commits, so a marker
# there merges with no gate run on main (16 Dec 2026: a squash merge quoting the marker in its
# message). Matched in any case, with any spacing (and - or _) inside the brackets: a stricter
# reading than GitHub's own, so no form GitHub honours gets through.
_SKIP_BRACKET = re.compile(r"\[[\s_-]*(skip[\s_-]*ci|ci[\s_-]*skip|no[\s_-]*ci|skip[\s_-]*actions|actions[\s_-]*skip)[\s_-]*\]", re.I)
_SKIP_CHECKS = re.compile(r"^[ \t]*skip-checks[ \t]*:[ \t]*true\b", re.I | re.M)


def skip_ci_marker(text: str) -> str | None:
    """The first skip marker in text, in its plain form ('[skip ci]', 'skip-checks: true'), or None.
    The form is rebuilt from the matched words, never copied from the (untrusted) text."""
    text = text or ""
    m = _SKIP_BRACKET.search(text)
    if m:
        return "[" + " ".join(re.split(r"[\s_-]+", re.sub(r"(?i)(skip|ci|no|actions)", r" \1 ", m.group(1)).strip().lower())) + "]"
    if _SKIP_CHECKS.search(text):
        return "skip-checks: true"
    return None


def skip_ci_problems(title: str, body: str, commits: list[tuple[str, str]]) -> list:
    """WF-01 wf-skip-ci-marker: a skip marker in the pull request's title, body or any of its commit
    messages (commits: (sha, message)). GitHub would run no workflow on the merge commit, so main
    would get a commit no gate ever judged."""
    out = []
    places = [("the pull request title", title), ("the pull request body", body)]
    places += [(f"commit {sha[:12]}", msg) for sha, msg in commits]
    for where, text in places:
        marker = skip_ci_marker(text)
        if marker:
            out.append(_P("wf-skip-ci-marker", None, f"{where} contains {marker}: GitHub would run no workflows on the merge commit "
                                                     "(the squash message is built from the title, body and commits); remove the marker"))
    return out


def with_problems(o: Outcome, problems: list) -> Outcome:
    """workflow_hardening's outcome with more WF problems added (each a Problem with its rule)."""
    if not problems:
        return o
    found = _findings(problems)
    if o.status == "FAIL":
        return Outcome("FAIL", o.reason, o.passed, o.total, new_findings=o.new_findings + len(problems),
                       backlog_findings=o.backlog_findings, detail=("; ".join(problems[:4]) + "; " + o.detail)[:900],
                       findings=list(o.findings) + found)
    if o.status != "PASS":
        return o
    return Outcome("FAIL", "workflow_hardening", 0, max(1, o.total), new_findings=len(problems),
                   detail="; ".join(problems[:8])[:900], findings=found)


def read_tree(root: Path, pattern: str) -> dict[str, str]:
    return {str(p.relative_to(root)): p.read_text(encoding="utf-8", errors="replace") for p in sorted(Path(root).glob(pattern))}


def with_dependabot_sync(o: Outcome, problems: list[str]) -> Outcome:
    """WF-01 also fails when .github/dependabot.yml does not follow <settings>/updates.yml
    (jobs, schedule, groups): Dependabot reads only dependabot.yml, so the team changes the schedule
    in updates.yml and the gate says what to copy across."""
    if not problems:
        return o
    # A removed 3.1.x shape is a configuration error, reported under WF-01 (no baseline), not hygiene.
    from .updates import REMOVED_SHAPE
    found = [{"file": ".github/dependabot.yml", "line": None, "message": p,
              "rule": "wf-dependabot-removed-shape" if REMOVED_SHAPE in p else "wf-dependabot-drift"} for p in problems]
    detail = "; ".join(problems[:4]) + (f"; {o.detail}" if o.status == "FAIL" and o.detail else "")
    return Outcome("FAIL", "workflow_hardening+dependabot_config_drift" if o.status == "FAIL" else "dependabot_config_drift", o.passed, o.total + 1,
                   new_findings=(o.new_findings if o.status == "FAIL" else 0) + len(problems), detail=detail[:900],
                   findings=list(o.findings) + found)


# --------------------------------------------------------------------------- HX-SUPPRESS

# Scanner ignore files that would take findings out of a check without a suppressions.yml entry.
IGNORE_FILES = {
    ".gitleaksignore": "PR-04 (Gitleaks); secrets are never excepted",
    ".semgrepignore": "PR-02, PR-02-HX and PR-05 (Semgrep)",
    ".checkov.yaml": "PR-07 (Checkov)",
    ".checkov.yml": "PR-07 (Checkov)",
}


def suppression_audit(files: list[str], extra_problems: list[str] | None = None) -> Outcome:
    """HX-SUPPRESS, the suppression audit: a product repo may except a finding only through
    suppressions.yml (dated, owned, reviewed). Scanner-native ways around a check fail here:
    ignore files anywhere in the tree (Semgrep reads nested .semgrepignore files too), plus the
    problems the caller adds (NuGet Audit switched off or suppressed in project files).
    Inline markers need no audit: the scanners run with them switched off (gitleaks
    --ignore-gitleaks-allow, semgrep --disable-nosem; checkov:skip counts as a PR-07 failure)."""
    problems = []
    for f in sorted(files):
        name = f.rsplit("/", 1)[-1]
        if name in IGNORE_FILES:
            problems.append(f"{f}: {name} would hide findings from {IGNORE_FILES[name]}; remove it and use suppressions.yml")
    problems += list(extra_problems or [])
    total = 1 + len(problems)
    if problems:
        return Outcome("FAIL", "scanner_suppression_outside_suppressions_yml", 0, total, new_findings=len(problems),
                       detail="; ".join(problems[:6]), findings=_findings(problems))
    return Outcome("PASS", "ok", 1, 1)


# NuGet Audit switched off, narrowed or suppressed in MSBuild files (HX-SUPPRESS). The gate forces
# NuGet Audit on with global properties and cross-checks with `dotnet list package --vulnerable`;
# this static audit names the setting, so the fix is clear and nothing relies on one layer.
MSBUILD_FILES = (".csproj", ".vbproj", ".fsproj", ".props", ".targets", ".rsp")
_NUGET_RULES = (
    (re.compile(r"<NuGetAudit\b[^>]*>\s*false\s*<", re.I), "sets NuGetAudit to false"),
    (re.compile(r"<NuGetAuditMode\b[^>]*>\s*direct\s*<", re.I), "sets NuGetAuditMode to direct (transitive packages unchecked)"),
    (re.compile(r"<NuGetAuditLevel\b[^>]*>\s*(moderate|high|critical)\s*<", re.I), "raises NuGetAuditLevel"),
    (re.compile(r"<NoWarn\b[^>]*>[^<]*NU19\d\d", re.I), "puts a NuGet Audit code (NU19xx) in NoWarn"),
    (re.compile(r"\bNoWarn\s*=\s*\"[^\"]*NU19\d\d", re.I), "puts a NuGet Audit code (NU19xx) in a NoWarn attribute"),
    (re.compile(r"<WarningsNotAsErrors\b[^>]*>[^<]*NU19\d\d", re.I), "puts a NuGet Audit code (NU19xx) in WarningsNotAsErrors"),
    (re.compile(r"<RestoreConfigFile\b[^>]*>", re.I), "sets RestoreConfigFile (restore reads a NuGet config the harness "
                                                         "does not check; keep the sources in NuGet.Config)"),
    (re.compile(r"TreatAsLocalProperty\s*=\s*\"[^\"]*(NuGetAudit|NoWarn|WarningsAsErrors|WarningsNotAsErrors|"
                r"CustomAfterMicrosoftCommonProps)", re.I), "overrides the harness's global NuGet Audit properties (TreatAsLocalProperty)"),
)
_RSP = re.compile(r"(NuGetAudit|nowarn|NoWarn|WarningsNotAsErrors|CustomAfterMicrosoftCommonProps|RestoreSources|RestoreConfigFile)", re.I)
# NuGet Audit reads vulnerability data from the audit sources, or from the package sources when none
# are set. A feed without that data (a local folder, most private mirrors) leaves it silent, with no
# warning (3.3.1, G9). nuget.org has the data.
NUGET_ORG = "api.nuget.org"
_RESTORE_SOURCES = re.compile(r"<RestoreSources\b[^>]*>(?P<val>[^<]*)<", re.I)
_NUGET_FIX = ("add nuget.org as an audit source: <auditSources><clear /><add key=\"nuget.org\" "
              "value=\"https://api.nuget.org/v3/index.json\" /></auditSources>")


def _xml_section(text: str, name: str) -> str | None:
    m = re.search(rf"<{name}\b[^>]*?(?:/>|>(?P<body>.*?)</{name}\s*>)", text, re.I | re.S)
    return None if m is None else (m.group("body") or "")


def _sources(body: str) -> list[tuple[str, str]]:
    return [(m.group(1), m.group(2)) for m in re.finditer(r"<add\b[^>]*?\bkey\s*=\s*\"([^\"]*)\"[^>]*?\bvalue\s*=\s*\"([^\"]*)\"",
                                                           body, re.I)]


def nuget_config_problems(files: dict[str, str]) -> list[str]:
    """HX-SUPPRESS: a NuGet.Config (any case, anywhere in the tree) that leaves NuGet Audit without
    vulnerability data: audit sources without nuget.org, or package sources cleared to feeds without
    nuget.org and no audit source (3.3.1, G9). NuGet stays silent then, so PR-01 would read "no
    vulnerable package"."""
    out = []
    for path, raw in sorted(files.items()):
        text = re.sub(r"<!--.*?-->", "", raw, flags=re.S)
        audit = _xml_section(text, "auditSources")
        if audit is not None:
            if not any(NUGET_ORG in v.lower() for _, v in _sources(audit)):
                out.append(f"{path}: <auditSources> does not list nuget.org, so NuGet Audit has no vulnerability data; {_NUGET_FIX}")
            continue
        pkg = _xml_section(text, "packageSources")
        disabled = {k.lower() for k, v in _sources(_xml_section(text, "disabledPackageSources") or "") if v.strip().lower() == "true"}
        cleared = pkg is not None and re.search(r"<clear\s*/?>", pkg, re.I) is not None
        if pkg is None and not disabled:
            continue
        # The sources NuGet uses: its default nuget.org (key nuget.org) unless <clear /> removes it, plus
        # those added here, less the disabled keys, which apply with or without <clear /> (3.3.1 F-06).
        sources = ([] if cleared else [("nuget.org", "https://" + NUGET_ORG + "/v3/index.json")]) + _sources(pkg or "")
        if not any(NUGET_ORG in v.lower() and k.lower() not in disabled for k, v in sources):
            what = ("<packageSources> is cleared to feeds without nuget.org" if cleared else
                    "<disabledPackageSources> switches nuget.org off")
            out.append(f"{path}: {what} and there is no <auditSources>, so "
                       f"NuGet Audit has no vulnerability data; {_NUGET_FIX}")
    return out
_SUPPRESS = re.compile(r"<NuGetAuditSuppress\b[^>]*\bInclude\s*=\s*\"([^\"]+)\"", re.I)


def nuget_audit_problems(files: dict[str, str], active_urls: set) -> list[str]:
    """path:line problems for NuGet Audit settings that a product must not set itself. A
    NuGetAuditSuppress item passes only when its URL is an active suppressions.yml entry's
    nuget_advisory_url (the gate generates those itself)."""
    out = []
    for path, text in sorted(files.items()):
        def line(pos):
            return text.count("\n", 0, pos) + 1
        if path.lower().endswith(".rsp"):
            for m in _RSP.finditer(text):
                out.append(f"{path}:{line(m.start())} sets {m.group(1)} on every build from a response file")
            continue
        for rx, what in _NUGET_RULES:
            for m in rx.finditer(text):
                out.append(f"{path}:{line(m.start())} {what}")
        for m in _RESTORE_SOURCES.finditer(text):
            if NUGET_ORG not in m.group("val").lower():
                out.append(f"{path}:{line(m.start())} sets RestoreSources without nuget.org, so NuGet Audit has no "
                           f"vulnerability data; {_NUGET_FIX} in NuGet.Config")
        for m in _SUPPRESS.finditer(text):
            if m.group(1).strip() not in active_urls:
                out.append(f"{path}:{line(m.start())} suppresses {m.group(1).strip()} without an active suppressions.yml entry "
                           f"(nuget_advisory_url)")
    return out
