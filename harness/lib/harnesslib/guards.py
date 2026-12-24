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

import os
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


HARNESS_WORKFLOWS = ("pr-gate.yml", "repo-nightly.yml", "repo-watch.yml", "codeql.yml", "dependabot-auto-merge.yml",
                     "full-scan.yml", "self-improve.yml", "pin-check.yml")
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
    return target.rsplit("/", 1)[-1] in HARNESS_WORKFLOWS + _companion_workflows() or bool(set(job.get("with") or {}) & set(HARNESS_INPUTS))


def _companion_workflows() -> tuple:
    """The add-ons' companion workflows (wfregistry; empty without an add-on). A fragment that cannot
    be read is WF-01's wf-registry problem (workflow_hardening)."""
    from . import wfregistry
    try:
        return wfregistry.companion_workflows()
    except wfregistry.RegistryError:
        return ()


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


def _is_registered_verdict(path: str, jname, job: dict, central: bool) -> bool:
    """A canonical job an add-on registered (wfregistry, workflow-rules.d), with its exact name: an
    add-on's verdict job, whose name renders only its own registered names. Where it may stand is the
    reserved-name rule's (wf-reserved-name)."""
    from . import wfregistry
    try:
        return wfregistry.is_canonical(path, jname, job, central)
    except wfregistry.RegistryError:
        return False


def _expression_verdict_problem(path: str, jname, job: dict, central: bool = False) -> list[str]:
    if _is_registered_verdict(path, jname, job, central):
        return []
    if _name_could_be_verdict(job):
        return [_P("wf-verdict-name-expression", path, f"{path}:{jname}: job name {str(job.get('name')).strip()!r} is an "
                   f"expression that could render as 'Final verdict' (the required check); give it a literal name")]
    return []


def _event_names(doc: dict) -> set:
    on = _on(doc)
    return set(on) if isinstance(on, (dict, list)) else {on} if isinstance(on, str) else set()


def _norm(v):
    return [v] if isinstance(v, str) else list(v or [])


def harness_source_problems(files: dict[str, str], source: str, verdict_template: dict | None = None,
                            channel: str | None = None, base_verdict=None) -> list[str]:
    """A product repo's run (the harness came from a released image of `source`): every call to the
    harness must be the harness at `source`, pinned to a full commit SHA (a release), and the pull
    request gate must be one of them. A branch, a tag or another repo is refused: it would run
    harness code nobody released or reviewed.

    The required check "Final verdict": exactly one job may have job id `verdict` or the name
    "Final verdict" (or the old name `verdict`) in the workflows that run on events, and it must
    be the caller's verdict job, shaped like the template (needs the gate call, if: always(), reads
    its verdict output, fails unless it is pass, no continue-on-error). A pull request can still
    edit its own caller; CODEOWNERS on .github/ is what keeps such an edit reviewed. WF-01 makes the drift visible and blocks it.

    4.0.0: a pin whose version comment names a beta (# vX.Y.Z-beta.N) while the repo's
    updates.yml harness_channel is stable is refused here too (wf-harness-channel), not only by
    WF-02's sync rule, which a dated baseline could hide. `channel` None reads the repo's setting;
    a setting that cannot be read counts as stable (the stricter channel).

    `base_verdict` (review r13 C1): None, or a function of a caller's file name that gives the verdict
    job of the release the base commit's caller of that same file pins (from the harness source, never
    the pull request), or None. A harness bump pull request may keep that job (Dependabot moves only the
    pin); nothing else but the pinned release's own template is accepted."""
    problems: list[str] = []
    if channel is None:
        channel = repo_channel()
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
            why = _channel_problem(text, target, at, channel)
            if why:
                problems.append(_P("wf-harness-channel", path, f"{path}:{jname}: {why}"))
            if target.lower() == prefix + "pr-gate.yml":
                gate_calls.append((path, str(jname)))
    if not gate_calls:
        problems.append(_P("wf-harness-missing", ".github/workflows",
                           f".github/workflows: no workflow calls {source}/.github/workflows/pr-gate.yml at a release commit"))
    problems += verdict_problems(gate_calls, verdicts, verdict_template, files, base_verdict)
    problems += pin_check_caller_problems(files, source)
    return problems


def _verdict_want(template: dict, caller: str) -> dict:
    """The template's verdict job as it reads in a caller whose gate call job is `caller`."""
    want = yaml.safe_load(yaml.safe_dump(template).replace("needs.harness.", f"needs.{caller}."))
    want["needs"] = [caller]
    return want


def verdict_problems(gate_calls: list[tuple[str, str]], verdicts: list[tuple[str, str, dict]],
                     template: dict | None, files: dict[str, str] | None = None, base_verdict=None) -> list[str]:
    """The one required check "Final verdict" (job id `verdict`): one job, in the gate caller's workflow, shaped like the template.
    base_verdict: see harness_source_problems (the base pin's template job is accepted too, for the same file only)."""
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
        from . import wfregistry
        out += [_P("wf-verdict-template", path, f"{path}: {msg}")
                for msg in wfregistry.caller_shape_problems((files or {}).get(path) or "")] if files is not None else []
        if caller not in _norm(job.get("needs")):
            out.append(_P("wf-verdict-needs", path, f"{path}:{jname}: verdict must need the harness call ({caller})"))
        if str(job.get("if", "")).replace("${{", "").replace("}}", "").strip() != "always()":
            out.append(_P("wf-verdict-if", path, f"{path}:{jname}: verdict must have if: always() (a skipped verdict is no verdict)"))
        if "continue-on-error" in job:
            out.append(_P("wf-verdict-continue-on-error", path, f"{path}:{jname}: verdict must not set continue-on-error"))
        if f"needs.{caller}.outputs.verdict" not in yaml.safe_dump(job.get("steps") or []):
            out.append(_P("wf-verdict-output", path, f"{path}:{jname}: verdict must read needs.{caller}.outputs.verdict"))
        if template is not None:
            want = _verdict_want(template, caller)
            have = dict(job)
            have["needs"] = _norm(have.get("needs"))
            if have != want:
                # A harness bump (review r13 C1): the job of the release the base commit pins, for this same
                # caller file, is accepted too. It comes from the harness source at the base pin, never from
                # the pull request, so a forged job still fails.
                prior = base_verdict(path.rsplit("/", 1)[-1]) if base_verdict is not None else None
                if isinstance(prior, dict) and have == _verdict_want(prior, caller):
                    continue
                diff = sorted(k for k in set(want) | set(have) if want.get(k) != have.get(k))
                out.append(_P("wf-verdict-template", path, f"{path}:{jname}: verdict differs from the template job "
                              f"(harness/templates/caller/pr-gate.yml) in: {', '.join(diff)}; copy the template's verdict job "
                              "(install-callers --apply, run from the pinned release, writes it)"))
    return out


def reserved_name_problems(files: dict[str, str], central: bool) -> list[str]:
    """WF-01 wf-reserved-name (4.0.0-beta.5): no job outside the canonical ones uses a reserved check
    name (Final, Branch, Draft verdict, the pin check's, and the names add-ons register in
    workflow-rules.d), or a name that could render as one. The same rule as an add-on's (wfregistry)."""
    from . import wfregistry
    try:
        msgs = wfregistry.reserved_name_problems(files, central)
    except wfregistry.RegistryError as exc:
        return [_P("wf-registry", "", f"a workflow rule fragment cannot be used: {exc}")]
    return [_P("wf-reserved-name", m.split(":", 1)[0], f"{m} (reserved check name)") for m in msgs]


def companion_caller_problems(files: dict[str, str]) -> list[str]:
    """WF-01 wf-companion-caller (4.0.0-beta.5, product repo): when a gate caller holds a job of an
    add-on's caller part (companion-calls.d), it holds all of them as in the part, and calls the
    companion workflow at the same release as the gate. The pin check requires the part from the
    companion's first release on (pincheck.companion_called)."""
    from . import paths, wfregistry
    try:
        comps = wfregistry.load_companions()
    except wfregistry.RegistryError as exc:
        return [_P("wf-registry", "", f"a companion call fragment cannot be used: {exc}")]
    out = []
    for c in comps:
        path = f"{wfregistry.WORKFLOWS_DIR}/{c.caller}"
        text = files.get(path)
        doc = wfregistry.load(text) if text else None
        try:
            part = (paths.home() / c.part).read_text(encoding="utf-8")
            jobs = set(wfregistry.part_jobs(part))
        except (OSError, wfregistry.RegistryError):
            out.append(_P("wf-registry", path, f"{path}: the {c.id} caller part cannot be read"))
            continue
        if not doc or not (jobs & set(doc.get("jobs") or {})):
            continue
        out += [_P("wf-companion-caller", path, f"{path}: {msg} ({fid}); copy the {c.id} jobs from "
                   f"harness/{c.part}") for fid, msg in wfregistry.companion_problems(text, part, c)]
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
                out += _expression_verdict_problem(path, jname, job, central=True)
    return out


# --------------------------------------------------------------------------- 4.0.0 (W1)
# The harness pin's channel and release (TODO row 2), and the self-improvement workflow.

RELEASE_CHECK_ENV = "HARNESS_WF_RELEASE_CHECK"
SELF_IMPROVE = "self-improve.yml"
# pull_request_target lives alone in this file (it calls SELF_IMPROVE): GitHub blocks the event in
# public repositories by default and a blocked run fails to start whole, so it must never share a
# file with the other self-improvement triggers (wf-si-prt-split).
SELF_IMPROVE_PR = "self-improve-pr.yml"
_PIN_COMMENT = r"^\s*-?\s*uses:\s*['\"]?{ref}['\"]?\s*#\s*(\S+)"


def repo_channel() -> str:
    """The repo's harness channel (updates.yml harness_channel); stable when it cannot be read."""
    try:
        from . import paths, updates
        return updates.load_updates(paths.setting("updates.yml")).harness_channel
    except Exception:  # noqa: BLE001 - stable is the stricter channel: a beta pin is then refused
        return "stable"


def _pin_comment(text: str, target: str, at: str) -> str:
    m = re.search(_PIN_COMMENT.format(ref=re.escape(f"{target}@{at}")), text, re.M)
    return m.group(1) if m else ""


def _channel_problem(text: str, target: str, at: str, channel: str) -> str:
    """Why a pin's version comment is not allowed on this channel ('' when it is, or has none)."""
    from . import versions
    comment = _pin_comment(text, target, at).removeprefix("v")
    if not comment or versions.parse_harness_version(comment) is None:
        return ""
    return versions.pin_channel_problem(comment, channel)


def _harness_pins(files: dict[str, str], source: str) -> list[tuple[str, str, str, str]]:
    """(file, job, commit, version comment) of every call to the approved harness pinned by a commit."""
    prefix = f"{source.lower()}/.github/workflows/"
    out = []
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
            target, _, at = str(job["uses"]).strip().partition("@")
            if target.lower().startswith(prefix) and re.fullmatch(r"[0-9a-f]{40}", at):
                out.append((path, str(jname), at, _pin_comment(text, target, at)))
    return out


def base_gate_pins(base: dict[str, str], source: str) -> dict[str, str]:
    """{caller file name: commit} of each base workflow whose job `harness` calls `source`'s pr-gate.yml
    pinned at a commit (review r13 C1: the release whose verdict job a bump pull request may keep). A file
    with more than one such pin, or with the call under another job id, gives nothing."""
    from . import wfregistry
    seen: dict[str, set] = {}
    for path, jname, sha, _c in _harness_pins(base, source):
        if _called_workflow(base, path, jname) != "pr-gate.yml":
            continue
        name = path.rsplit("/", 1)[-1]
        seen.setdefault(name, set()).add(sha if jname == wfregistry.GATE_JOB else "")
    return {n: next(iter(s)) for n, s in seen.items() if len(s) == 1 and "" not in s}


class ReleaseLookupFailed(Exception):
    """A tag or release of the harness source could not be read: WF-01 ends ERROR, never PASS."""


RELEASE_TOKEN_ENV = "HARNESS_RELEASE_TOKEN"


def _release_lookup(harness: bool = True):
    """The GitHub lookup for WF-01's release-pin check: the live API, or offline (the plants'
    simulated gate, HARNESS_SI_FAKEGH set) the fake GitHub, which gh.client() refuses inside GitHub
    Actions, so a workflow can never be pointed at it. harness False: a lookup in this repo (the
    job token, never HARNESS_RELEASE_TOKEN)."""
    from .selfimprove import gh as ghmod
    if not os.environ.get(ghmod.FAKE_ENV, "").strip():
        from .releasecheck import live_gh_get
        # A private harness repo: the job token cannot read it, so the caller may pass a read-only token
        # for the harness repo (secret HARNESS_RELEASE_TOKEN), used for this lookup only.
        own = os.environ.get(RELEASE_TOKEN_ENV, "").strip() if harness else ""
        if own:
            return lambda path: live_gh_get(path, token=own)
        return live_gh_get
    client = ghmod.client(read_only=True)

    def get(path: str):
        try:
            return 200, client.request("GET", path)
        except ghmod.GitHubError as exc:
            return exc.status, None
    return get


def release_pin_problems(files: dict[str, str], source: str, gh_get) -> list[str]:
    """TODO row 2: every harness pin must be the commit of a published release of `source`: a
    '# vX.Y.Z' comment, a tag of that name on that exact commit, and a GitHub release for the tag
    that is not a draft (a beta must be a pre-release, a final must not). gh_get(path) returns
    (HTTP status, JSON). A lookup that fails raises ReleaseLookupFailed (never a pass)."""
    from . import versions
    lk = versions.Lookups(gh_get, None)
    problems, seen = [], {}
    for path, jname, sha, comment in _harness_pins(files, source):
        where = f"{path}:{jname}: harness pinned at {sha[:12]}"
        vm = re.fullmatch(r"v?(\d+\.\d+\.\d+(?:-beta\.[1-9]\d*)?)", comment or "")
        if not vm:
            problems.append(_P("wf-harness-release", path, f"{where} without a '# vX.Y.Z' comment: not a published harness "
                               "release that can be checked; pin a release commit with its version comment"))
            continue
        tag = f"v{vm.group(1)}"
        if tag not in seen:
            commit, problem = versions.tag_commit(lk, source, tag)
            if problem and problem != "missing":
                raise ReleaseLookupFailed(f"tag {tag} of {source} could not be read: {problem}")
            if problem == "missing":
                # A private repo answers 404 for every path, the tag's included: tell "no such tag"
                # from "this token cannot see the harness repo" (GATE-12).
                code, _ = gh_get(f"/repos/{source}")
                if code != 200:
                    raise ReleaseLookupFailed(
                        f"the harness repo {source} cannot be read with this token (HTTP {code}), so tag {tag} cannot be "
                        f"checked. A private harness repo: give the caller a read-only token for it as the secret "
                        f"{RELEASE_TOKEN_ENV}, both as an Actions secret and as a Dependabot secret (a run that Dependabot "
                        f"starts gets Dependabot secrets only) (harness/docs/TO-CONFIGURE.md)")
            release = None
            if not problem:
                code, body = gh_get(f"/repos/{source}/releases/tags/{tag}")
                if code == 404:
                    release = "none"
                elif code != 200 or not isinstance(body, dict):
                    raise ReleaseLookupFailed(f"the GitHub release {tag} of {source} could not be read: HTTP {code}")
                elif body.get("draft"):
                    release = "draft"
                elif bool(body.get("prerelease")) != ("-beta." in tag):
                    release = "prerelease" if body.get("prerelease") else "final"
            seen[tag] = (commit, problem, release)
        commit, problem, release = seen[tag]
        if problem == "missing":
            why = f"{source} has no tag {tag}"
        elif commit != sha:
            why = f"it is not the {tag} release commit ({str(commit)[:12]})"
        elif release == "none":
            why = f"tag {tag} has no published GitHub release"
        elif release == "draft":
            why = f"the GitHub release {tag} is a draft"
        elif release == "prerelease":
            why = f"the GitHub release {tag} is a pre-release but the tag is not a beta"
        elif release == "final":
            why = f"{tag} is a beta but its GitHub release is not marked pre-release"
        else:
            continue
        problems.append(_P("wf-harness-release", path, f"{where} '# {comment}': not a published harness release: {why}; "
                           "pin a release commit with its version comment"))
    return problems


# --------------------------------------------------------------------------- 4.0.0-beta.5 (FR12-3)
# A pull request must not move a harness pin back to an older release: a `pull_request` run uses the
# pull request's own caller file, so the older release's whole gate (its WF-01 included) would judge
# it. WF-01 refuses it here (wf-harness-downgrade) for every release from this one on; the pin check
# (pin-check.yml, pull_request_target, so the caller file and pin come from the default branch, which the
# pull request cannot change) refuses it whatever the head pins, older releases included.

PIN_CHECK = "pin-check.yml"
# The label that marks an intentional rollback: on a pull request opened by a person, whose latest commit
# someone else with write access approved (Triage can add labels, so the label alone is no approval).
PIN_ROLLBACK_LABEL = "harness-pin-rollback"


def pin_downgrade_problems(head: dict[str, str], base: dict[str, str] | None, source: str,
                           rollback: str = "") -> list:
    """WF-01 wf-harness-downgrade: no harness pin of the head may be older, in release order
    (versions.HarnessVersion: a beta sorts before its final, 4.0.0-beta.10 after -beta.9), than the base
    commit's pin of the same harness workflow. Pins are matched by the harness workflow they call
    (pr-gate.yml, ...), not by the caller's file name, so renaming the caller changes nothing; a call of
    a workflow the base does not call is compared with the base's oldest pin. The version is the pin's
    comment: release_pin_problems proves it names the release of that exact commit (run it on the head
    too). A head comment that is not a release version is refused here as well. base None or empty: the
    base has no harness pin (the first install), nothing to compare. `rollback` set (why the rollback is
    allowed): the problems are not returned."""
    from . import versions
    base_pins = _harness_pins(base or {}, source)
    if not base_pins:
        return []

    def version_of(comment: str):
        return versions.parse_harness_version(str(comment or "").removeprefix("v"))

    by_wf: dict[str, list] = {}
    for path, jname, sha, comment in base_pins:
        v = version_of(comment)
        if v is not None:
            by_wf.setdefault(_called_workflow(base or {}, path, jname), []).append(v)
    if not by_wf:
        return []
    oldest_any = min(v for vs in by_wf.values() for v in vs)
    problems = []
    for path, jname, sha, comment in _harness_pins(head, source):
        called = _called_workflow(head, path, jname)
        floor = min(by_wf[called]) if called in by_wf else oldest_any
        v = version_of(comment)
        where = f"{path}:{jname}: harness pinned at {sha[:12]}"
        if v is None:
            problems.append(_P("wf-harness-downgrade", path, f"{where} '# {comment or 'no comment'}': not a release "
                               f"version, so it cannot be shown to be no older than the base commit's v{floor}"))
        elif v < floor:
            problems.append(_P("wf-harness-downgrade", path, f"{where} '# {comment}': v{v} is older than the base "
                               f"commit's v{floor} of {called}; an older harness release would judge this pull "
                               f"request. Pin v{floor} or newer (or update the branch from its base)"))
    if problems and rollback:
        return []
    return problems


def _called_workflow(files: dict[str, str], path: str, jname: str) -> str:
    """The harness workflow file name (pr-gate.yml, ...) a pinned job calls."""
    try:
        job = (yaml.safe_load(files.get(path, "")) or {}).get("jobs", {}).get(jname) or {}
    except (yaml.YAMLError, AttributeError):
        return ""
    return str(job.get("uses", "")).partition("@")[0].rsplit("/", 1)[-1].lower()


def pin_rollback_allowed(event: dict, gh_get, repo: str, agent_logins: list | None = None,
                         head_sha: str = "") -> tuple[str, str]:
    """(why allowed, '') or ('', why not) for an intentional harness rollback on this pull request:
    - the pull request is opened by a person (a User account, not a bot, not an agent login);
    - it carries the label PIN_ROLLBACK_LABEL now (read from the API, not the event: a re-run sees it);
    - a person (as for the author) other than the author with write, maintain or admin access approved the head commit
      itself (their latest review is APPROVED with commit_id == head_sha), so a push after the approval
      needs a new one (review of #324, S2; the label alone is no approval, Triage can add labels).
    Anything that cannot be read counts as not allowed."""
    from . import botpr
    pr = (event or {}).get("pull_request") or {}
    user = pr.get("user") or {}
    login = str(user.get("login") or "").strip()
    agents = {x.lower() for x in (agent_logins or [])} | {x.lower() for x in botpr.KNOWN_AGENT_LOGINS}

    def person(account: dict) -> bool:
        # The author and the approver alike (review of #324 R1): a User account, no [bot] login, not an
        # agent login (KNOWN_AGENT_LOGINS, HARNESS_AGENT_LOGINS, HARNESS_FULL_DRAFT_AUTHORS).
        who = str((account or {}).get("login") or "").strip().lower()
        return bool(who) and str((account or {}).get("type")) == "User" and not who.endswith("[bot]") and who not in agents

    if not person(user):
        return "", f"the pull request is opened by {login or 'an unknown account'}, not a person"
    number = pr.get("number")
    head_sha = head_sha or str((pr.get("head") or {}).get("sha") or "")
    code, body = gh_get(f"/repos/{repo}/issues/{number}/labels?per_page=100")
    if code != 200 or not isinstance(body, list):
        return "", f"the pull request's labels could not be read (HTTP {code})"
    if PIN_ROLLBACK_LABEL not in {str((x or {}).get("name", "")) for x in body if isinstance(x, dict)}:
        return "", f"the pull request has no {PIN_ROLLBACK_LABEL} label"
    latest: dict[str, dict] = {}
    for page in range(1, 11):
        code, body = gh_get(f"/repos/{repo}/pulls/{number}/reviews?per_page=100&page={page}")
        if code != 200 or not isinstance(body, list):
            return "", f"the reviews could not be read (HTTP {code})"
        for rv in body:
            who = str(((rv or {}).get("user") or {}).get("login") or "")
            if who and str(rv.get("state")) in ("APPROVED", "CHANGES_REQUESTED", "DISMISSED"):
                latest[who] = rv            # oldest first: the last one a person left counts
        if len(body) < 100:
            break
    else:
        return "", "more than 1,000 reviews: the approvals could not all be read"
    for who, rv in latest.items():
        if who.lower() == login.lower() or rv.get("state") != "APPROVED" or str(rv.get("commit_id")) != head_sha:
            continue
        if not person(rv.get("user") or {}):
            continue                # a bot or an agent with write access approves nothing here
        code, perm = gh_get(f"/repos/{repo}/collaborators/{who}/permission")
        if code != 200 or not isinstance(perm, dict):
            continue
        role = str(perm.get("role_name") or perm.get("permission") or "").lower()
        if role in ("admin", "maintain", "write"):
            return (f"rollback opened by {login}, label {PIN_ROLLBACK_LABEL}, head {head_sha[:12]} approved by "
                    f"{who} ({role})"), ""
    return "", (f"no approval of the head commit {head_sha[:12]} by a person other than the author with write access "
                "(not a bot or agent). A person approves the pull request after its last push, then a person re-runs "
                "this failed check: an approval does not start it")


# The pin check's own caller (FR12-3, review of #324 M2 and S1): it must stay on pull_request_target
# alone, unconditional, and no other job may report its check name.
PIN_CHECK_JOB = "Harness pin check"
PIN_CHECK_NAMES = ("harness pin check", "pin not older than the base", "harness pin check / pin not older than the base")
PIN_CHECK_TYPES = ("opened", "synchronize", "reopened", "labeled", "unlabeled")


def _calls(job: dict, source: str, workflow: str) -> bool:
    ref = str(job.get("uses", "")).strip().lower()
    return ref.startswith(f"{source.lower()}/.github/workflows/{workflow}@")


def _name_could_be(job: dict, names) -> bool:
    """The job's name (literal, or an expression that could render as it) is one of `names`."""
    name = " ".join(str(job.get("name", "")).split())
    if "${{" not in name:
        return name.lower() in names
    parts = _EXPR.split(name)
    if len(parts) == 1:
        return True
    pattern = r".*".join(r"\s*".join(re.escape(w) for w in x.split(" ")) for x in parts)
    return any(re.fullmatch(pattern, n, re.I) is not None for n in names)


def _template_verdict_name() -> str:
    """The caller template's verdict job name (an expression that renders only the verdict names); ''
    when the template cannot be read (then no name is exempt: fail closed)."""
    try:
        from . import paths
        doc = yaml.safe_load((paths.home() / "templates" / "caller" / "pr-gate.yml").read_text(encoding="utf-8"))
        return " ".join(str(doc["jobs"]["verdict"]["name"]).split())
    except Exception:  # noqa: BLE001 - unreadable: nothing exempt
        return ""


def pin_check_caller_problems(files: dict[str, str], source: str, require: bool = False) -> list:
    """WF-01 and the pin check, rule wf-pin-check-caller: every workflow that calls the harness's
    pin-check.yml runs on pull_request_target alone (types at least PIN_CHECK_TYPES), every job in it is
    that one pinned call with no steps and no `if:`, named PIN_CHECK_JOB; no other job anywhere has a
    name that could render as the pin check's (a job in the pull request could report the required
    check). require: there must be such a caller (the base has one)."""
    out, found = [], False
    verdict_name = _template_verdict_name()
    for path, text in sorted(files.items()):
        try:
            doc = yaml.safe_load(text)
        except yaml.YAMLError:
            continue
        if not isinstance(doc, dict) or not isinstance(doc.get("jobs"), dict):
            continue
        jobs = doc["jobs"]
        calls = [j for j in jobs.values() if isinstance(j, dict) and _calls(j, source, PIN_CHECK)]
        for jname, job in jobs.items():
            if not isinstance(job, dict) or _calls(job, source, PIN_CHECK):
                continue
            if verdict_name and " ".join(str(job.get("name", "")).split()) == verdict_name:
                continue        # the template's verdict name renders only Draft, Branch or Final verdict
            if _is_registered_verdict(path, jname, job, central=False):
                continue        # an add-on's verdict job: renders only its registered names (4.0.0-beta.5)
            if _name_could_be(job, PIN_CHECK_NAMES):
                out.append(_P("wf-pin-check-caller", path, f"{path}:{jname}: job name {str(job.get('name')).strip()!r} "
                              "could report the pin check's required check; only the pin check caller may use it"))
        if not calls:
            continue
        found = True
        on = _on(doc)
        events = _event_names(doc)
        types = set(_norm(((on or {}).get("pull_request_target") or {}).get("types"))) if isinstance(on, dict) else set()
        why = []
        if events != {"pull_request_target"}:
            why.append(f"runs on {', '.join(sorted(map(str, events))) or 'nothing'}, not pull_request_target alone")
        elif not set(PIN_CHECK_TYPES) <= types:
            why.append(f"pull_request_target types miss {', '.join(t for t in PIN_CHECK_TYPES if t not in types)}")
        if not _self_improve_caller(doc, source, PIN_CHECK):
            why.append("has a job that is not one pinned call of pin-check.yml with no steps")
        if any(isinstance(j, dict) and "if" in j for j in jobs.values()):
            why.append("a job has an if: condition (a skipped job reports success)")
        if any(isinstance(j, dict) and " ".join(str(j.get("name", "")).split()) != PIN_CHECK_JOB for j in calls):
            why.append(f"the job is not named {PIN_CHECK_JOB!r} (the required check's name)")
        for w in why:
            out.append(_P("wf-pin-check-caller", path, f"{path}: the pin check caller {w}; keep it as "
                          "harness/templates/caller/pin-check.yml"))
    if require and not found:
        out.append(_P("wf-pin-check-caller", ".github/workflows", f".github/workflows: no workflow calls {source}'s "
                      "pin-check.yml, which the default branch has (the pin check would stop running)"))
    return out


def _self_improve_caller(doc: dict, source: str, workflow: str = SELF_IMPROVE) -> bool:
    """A product repo's self-improvement caller: every job is a call of the approved harness's
    self-improve.yml pinned by a commit, with no steps of its own (no code runs in the caller).
    workflow=PIN_CHECK: the same shape for the pin check caller (FR12-3)."""
    jobs = doc.get("jobs") or {}
    want = f"{source.lower()}/.github/workflows/{workflow}@"
    if not isinstance(jobs, dict) or not jobs:
        return False
    for job in jobs.values():
        if not isinstance(job, dict) or "steps" in job or "runs-on" in job:
            return False
        ref = str(job.get("uses", "")).strip()
        if not ref.lower().startswith(want) or not re.fullmatch(r"[0-9a-f]{40}", ref.rsplit("@", 1)[-1]):
            return False
    return True


def _local_self_improve_caller(doc: dict) -> bool:
    """The harness repo's self-improve-pr.yml: every job is the local call of its own self-improve.yml
    (whose rules self_improve_problems checks), with no steps of its own."""
    jobs = doc.get("jobs") or {}
    if not isinstance(jobs, dict) or not jobs:
        return False
    return all(isinstance(job, dict) and "steps" not in job and "runs-on" not in job
               and str(job.get("uses", "")).strip() == f"./.github/workflows/{SELF_IMPROVE}" for job in jobs.values())


def _prt_accepted(path: str, doc: dict, harness_source: str) -> bool:
    """pull_request_target is refused (wf-pull-request-target) except for self-improvement: in a
    product repo its caller as above; in the harness repo self-improve-pr.yml calling its own
    self-improve.yml (default-branch checkout only, no event text in run:)."""
    if harness_source:
        return _self_improve_caller(doc, harness_source) or _self_improve_caller(doc, harness_source, PIN_CHECK)
    name = path.rsplit("/", 1)[-1]
    if name in _prt_workflows():
        return registered_prt_shape(doc) == []
    return name == SELF_IMPROVE_PR and _local_self_improve_caller(doc)


# 4.0.0-beta.5 (SM4): an add-on's pull_request_target workflow in the harness repo (the Integrity lock,
# registered in workflow-rules.d prt_workflows). WF-01 accepts it in that file only, in the read-only
# shape: pull_request_target alone, top-level permissions {}, every job read-only, no secret, no
# checkout or fetch of pull request code (wfregistry.prt_readonly_shape).
def _prt_workflows() -> tuple:
    from . import wfregistry
    try:
        return wfregistry.load_rules().prt_workflows
    except wfregistry.RegistryError:
        return ()


def registered_prt_shape(doc: dict) -> list[str]:
    """What keeps a registered pull_request_target workflow from the read-only shape ([] when it has it)."""
    from . import wfregistry
    return wfregistry.prt_readonly_shape(doc)


SI_SWITCH_JOB = "si-switch"
SI_SWITCH_IF = "vars.HARNESS_SELF_IMPROVE == 'on'"
SI_ENABLED_IF = "needs.si-switch.outputs.enabled == 'on'"
SI_WRITE_SECRETS = ("HARNESS_SI_APP_PRIVATE_KEY", "HARNESS_SI_AGENT_TOKEN")
SI_ENVIRONMENT = "harness-self-improve"
SI_AI_WRITE_OK = ("copilot-requests", "id-token")       # the AI credential, never a GitHub write
_AI_STEP = re.compile(r"ai-role\.sh|self-improve\s+code\b")
_UNTRUSTED_RUN = re.compile(r"\$\{\{[^}]*(github\.event\.|github\.head_ref|inputs\.)")
_PR_REF = re.compile(r"pull_request\.head|head_ref|workflow_run\.head")


def _flat(v) -> str:
    return " ".join(str(v or "").replace("${{", " ").replace("}}", " ").split())


def self_improve_problems(path: str, doc: dict) -> list[str]:
    """The harness repo's self-improve.yml (plan 3.9, 4.1, 4.3, 4.4), checked by WF-01 so a pull
    request cannot loosen it unseen:
    - wf-si-switch: the first job (si-switch) runs only when the variable is exactly `on`, and every
      other job needs it and runs only when it reported enabled;
    - wf-si-untrusted: no checkout of pull request code (pull_request_target runs with the default
      branch's secrets) and no event value or input in a run: script (env only);
    - wf-si-ai-credential: a job that runs the AI (ai-role.sh, `self-improve code`) holds no GitHub
      write scope (only copilot-requests and id-token) and none of the write secrets;
    - wf-si-write-secret: the App key and the agent token only in jobs in harness-self-improve;
    - wf-si-write-scope: no job holds contents: write, administration or write-all. What needs Contents
      write (the push; the ready and draft calls, which GitHub refuses without it) uses the harness
      App's token, minted in a job in harness-self-improve, never the job token."""
    out: list[str] = []
    jobs = doc.get("jobs") or {}
    if not isinstance(jobs, dict):
        return out
    switch = jobs.get(SI_SWITCH_JOB)
    if not isinstance(switch, dict) or _flat(SI_SWITCH_IF) not in _flat(switch.get("if")):
        out.append(_P("wf-si-switch", path, f"{path}:{SI_SWITCH_JOB}: the self-improvement switch: the first job must "
                      f"have if: {SI_SWITCH_IF} (off unless the variable is exactly on)"))
    for jname, job in jobs.items():
        if not isinstance(job, dict):
            continue
        text = yaml.safe_dump(job)
        if jname != SI_SWITCH_JOB and (SI_SWITCH_JOB not in _norm(job.get("needs")) or _flat(SI_ENABLED_IF) not in _flat(job.get("if"))):
            out.append(_P("wf-si-switch", path, f"{path}:{jname}: the self-improvement switch: the job must need {SI_SWITCH_JOB} "
                          f"and run only if {SI_ENABLED_IF}"))
        perms = job.get("permissions")
        if isinstance(perms, str) or not isinstance(perms, dict):
            out.append(_P("wf-si-write-scope", path, f"{path}:{jname}: self-improve.yml may never hold default or "
                          f"blanket permissions; list the scopes the job needs"))
            perms = {}
        for scope in ("contents", "administration"):
            if str(perms.get(scope, "")).strip().lower() == "write":
                out.append(_P("wf-si-write-scope", path, f"{path}:{jname}: self-improve.yml may never hold {scope}: write "
                              "(the harness App pushes and marks pull requests ready, from the environment harness-self-improve)"))
        steps = [s for s in job.get("steps") or [] if isinstance(s, dict)]
        for st in steps:
            uses = str(st.get("uses", ""))
            ref = (st.get("with") or {}).get("ref") if uses.startswith("actions/checkout@") else None
            if ref is not None and _PR_REF.search(str(ref)):
                out.append(_P("wf-si-untrusted", path, f"{path}:{jname}: checks out pull request code or event text "
                              f"(ref: {str(ref)[:60]}); self-improvement checks out the default branch or a commit the harness read"))
            if "run" in st and _UNTRUSTED_RUN.search(str(st["run"])):
                out.append(_P("wf-si-untrusted", path, f"{path}:{jname}: a run: script holds pull request code or event text "
                              "(an expression of github.event, github.head_ref or inputs); pass it through env"))
        is_ai = any(_AI_STEP.search(str(st.get("run", ""))) for st in steps)
        used = [n for n in SI_WRITE_SECRETS if re.search(rf"secrets\.{n}\b", text)]
        if is_ai:
            wide = sorted(k for k, v in perms.items() if str(v).strip().lower() == "write" and k not in SI_AI_WRITE_OK)
            if wide or used:
                out.append(_P("wf-si-ai-credential", path, f"{path}:{jname}: an AI job holds a GitHub write credential "
                              f"({', '.join(wide + used)}); the AI jobs get read scopes and the AI credential only"))
        env_name = job.get("environment")
        env_name = env_name.get("name") if isinstance(env_name, dict) else env_name
        if used and str(env_name or "") != SI_ENVIRONMENT:
            out.append(_P("wf-si-write-secret", path, f"{path}:{jname}: {', '.join(used)} used outside the environment "
                          f"{SI_ENVIRONMENT} (a pull request branch could read a repo-level secret)"))
    return out


# Scopes that let a job report a check run or a commit status, so a check named "Final verdict"
# (the required check) without a job of that name: through the API, with the job token, which
# belongs to the same GitHub Actions app the ruleset binds the check to (3.3.0 fix I2).
from .wfregistry import CHECK_WRITE_SCOPES  # noqa: E402,F401 - one rule, kept in wfregistry (core)
from .wfregistry import check_write_scopes as _check_write_scopes  # noqa: E402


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


# WF-02 expression injection (4.0.0, G-2): a `${{ }}` expression is pasted into the script text before
# the shell (or github-script's JavaScript) runs it, so an event value a pull request author, an issue
# or comment writer or a committer chooses can run commands in the job. These are the values such a
# person sets; a dotted path, `*` for any one item of a list ([0], ['x'] and ["x"] are read the same).
UNTRUSTED_CONTEXT = tuple(p.split(".") for p in (
    "github.head_ref",
    "github.event.issue.title", "github.event.issue.body",
    "github.event.pull_request.title", "github.event.pull_request.body",
    "github.event.pull_request.head.ref", "github.event.pull_request.head.label",
    "github.event.pull_request.head.repo.default_branch",
    "github.event.comment.body", "github.event.review.body", "github.event.review_comment.body",
    "github.event.discussion.title", "github.event.discussion.body",
    "github.event.pages.*.page_name",
    "github.event.commits.*.message", "github.event.commits.*.author.name", "github.event.commits.*.author.email",
    "github.event.commits.*.committer.name", "github.event.commits.*.committer.email",
    "github.event.head_commit.message", "github.event.head_commit.author.name", "github.event.head_commit.author.email",
    "github.event.head_commit.committer.name", "github.event.head_commit.committer.email",
    "github.event.workflow_run.head_branch", "github.event.workflow_run.display_title",
    "github.event.workflow_run.head_commit.message", "github.event.workflow_run.head_commit.author.name",
    "github.event.workflow_run.head_commit.author.email", "github.event.workflow_run.pull_requests.*.head.ref",
    "github.event.check_suite.head_branch", "github.event.check_run.check_suite.head_branch",
    "github.event.merge_group.head_commit.message",
    # SEC5-9: label, milestone and release text. Not github.ref_name: on a pull request it is
    # "<n>/merge", and only people with push access name the branch of a push (github.head_ref covers
    # a pull request's branch).
    # SEC6-6: what a fork's owner writes about the fork, and the committer of a workflow_run head. Still
    # not github.ref_name (above) and not inputs.* (the caller's to check, below): no outside person sets
    # them; a branch name a pushed commit carries needs push access.
    "github.event.pull_request.head.repo.description", "github.event.pull_request.head.repo.homepage",
    "github.event.workflow_run.head_repository.description",
    "github.event.workflow_run.head_commit.committer.name", "github.event.workflow_run.head_commit.committer.email",
    "github.event.label.name", "github.event.label.description",
    "github.event.milestone.title", "github.event.milestone.description",
    "github.event.release.name", "github.event.release.body", "github.event.release.tag_name",
))
# Not followed (documented limit, CHECKS.md WF-02): `inputs.*` of a workflow_call or workflow_dispatch
# (the caller or the person who starts it chose them) and step or job outputs.
_INJ_EXPR = re.compile(r"\$\{\{(.*?)\}\}", re.S)
_EXPR_REF = re.compile(r"(?<![\w.'\"])(github|env)((?:\.[\w*-]+)*)", re.I)


def _expr_refs(expr: str) -> list[str]:
    """The context paths an expression reads, lower case (expressions ignore case), with x['y'] as x.y
    and a list index as *."""
    e = re.sub(r"\s*\[\s*(['\"])([^'\"]*)\1\s*\]", lambda m: "." + m.group(2), expr)
    e = re.sub(r"\s*\[\s*(\d+|\*)\s*\]", ".*", e)
    e = re.sub(r"\s*\.\s*", ".", e)
    return [(m.group(1) + m.group(2)).lower() for m in _EXPR_REF.finditer(e)]


def _untrusted_ref(ref: str) -> bool:
    """True when the path is (or holds, or is part of) a value an outside person sets: toJSON(github.event)
    and github.event.pull_request hold the title too."""
    parts = ref.split(".")
    for u in UNTRUSTED_CONTEXT:
        n = min(len(parts), len(u))
        if all(a == b or "*" in (a, b) for a, b in zip(parts[:n], u[:n])):
            return True
    return False


def _expressions(text: str) -> list[str]:
    """The bodies of the ${{ }} expressions in text. A string literal ('...', '' is a quote inside it)
    may hold "}}" without ending the expression (SEC5-9)."""
    out, i, n = [], 0, len(text)
    while True:
        start = text.find("${{", i)
        if start < 0:
            return out
        j, quote = start + 3, False
        while j < n:
            c = text[j]
            if quote:
                if c == "'" and text[j + 1:j + 2] == "'":
                    j += 2
                    continue
                if c == "'":
                    quote = False
            elif c == "'":
                quote = True
            elif text.startswith("}}", j):
                break
            j += 1
        out.append(text[start + 3:j])
        i = j + 2


def _only_a_comparison(expr: str) -> bool:
    """True when the expression's value can only be true or false: a comparison at the top level with
    no && or || there (those return one of their operands, which may be the event value)."""
    bare = re.sub(r"'(?:[^']|'')*'", "''", expr)
    depth, top = 0, []
    for c in bare:
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
        elif depth == 0:
            top.append(c)
    t = "".join(top)
    return bool(re.search(r"==|!=|<=|>=|<|>", t)) and "&&" not in t and "||" not in t


def _env_map(*levels) -> dict:
    out: dict = {}
    for level in levels:
        if isinstance(level, dict):
            out.update({str(k).lower(): str(v) for k, v in level.items()})
    return out


def injection_problems(path: str, doc: dict) -> list:
    """WF-02 `wf-expression-injection`: a run: script, or the script: of actions/github-script, that
    expands an untrusted event value (UNTRUSTED_CONTEXT) itself or through an env value that holds one
    (`${{ env.TITLE }}` is pasted in the same way). Passing the value through env: and reading
    "$TITLE" in the shell is the safe form and is not reported."""
    out = []
    for jname, job in (doc.get("jobs") or {}).items():
        if not isinstance(job, dict):
            continue
        for step in job.get("steps") or []:
            if not isinstance(step, dict):
                continue
            uses = str(step.get("uses", ""))
            scripts = []
            if "run" in step:
                scripts.append(("a run: script", str(step.get("run") or "")))
            if uses.split("@")[0].lower() == "actions/github-script" and isinstance(step.get("with"), dict) \
                    and "script" in step["with"]:
                scripts.append(("a github-script script:", str(step["with"].get("script") or "")))
            if not scripts:
                continue
            env = _env_map(doc.get("env"), job.get("env"), step.get("env"))
            # Followed to a fixed point (SEC5-9): B: ${{ env.A }} holds what A holds.
            tainted: set = set()
            while True:
                more = {k for k, v in env.items() if k not in tainted and any(
                    _untrusted_ref(r) or (r.startswith("env.") and r.split(".")[1] in tainted)
                    for x in _expressions(v) if not _only_a_comparison(x) for r in _expr_refs(x))}
                if not more:
                    break
                tainted |= more
            seen = set()
            for what, text in scripts:
                for expr in _expressions(text):
                    if _only_a_comparison(expr):
                        continue
                    for ref in _expr_refs(expr):
                        bad = _untrusted_ref(ref) if ref.startswith("github") else \
                            ref.startswith("env.") and ref.split(".")[1] in tainted
                        if bad and ref not in seen:
                            seen.add(ref)
                            via = f" (env.{ref.split('.')[1]} holds an event value)" if ref.startswith("env.") else ""
                            out.append(_P("wf-expression-injection", path,
                                          f"{path}:{jname}: {what} expands ${{{{ {ref} }}}}{via} into the script "
                                          "text: expression injection (a title, branch name, comment or commit "
                                          "message can run commands); pass it through env: and quote \"$VAR\""))
    return out


def workflow_hardening(files: dict[str, str], allowed_owners: tuple = ("actions", "github"), harness_source: str = "",
                       verdict_template: dict | None = None, channel: str | None = None, pin_lookup=None,
                       base_verdict=None) -> Outcome:
    """WF-01 and WF-02 in one pass. A product repo's run (`harness_source` set) also checks every
    harness pin against the source's releases when `pin_lookup` (gh_get: path -> (status, json)) is
    given, or the environment sets HARNESS_WF_RELEASE_CHECK=1 (TODO row 2: a non-release pin is
    refused at pull request time, not the next night)."""
    if harness_source:
        problems: list[str] = harness_source_problems(files, harness_source, verdict_template, channel, base_verdict)
    else:
        # The harness repo itself: its gate caller (gate.yml) holds the one `verdict` job.
        problems = other_verdict_jobs(files, {("gate.yml", "verdict")})
    problems += reserved_name_problems(files, central=not harness_source)
    if harness_source:
        problems += companion_caller_problems(files)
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
        if "pull_request_target" in events and not _prt_accepted(path, doc, harness_source):
            lock_why = registered_prt_shape(doc) if not harness_source and path.rsplit("/", 1)[-1] in _prt_workflows() else []
            problems.append(_P("wf-pull-request-target", path, f"{path}: uses pull_request_target"
                               + (f"; only the self-improvement caller and the pin check caller may (every job a pinned call of "
                                  f"{harness_source}'s self-improve.yml, or of its pin-check.yml, no steps of its own)" if harness_source else
                                  f"; a registered pull_request_target workflow may only in the read-only shape ({'; '.join(lock_why)})" if lock_why else
                                  f"; only {SELF_IMPROVE_PR}, calling ./.github/workflows/{SELF_IMPROVE}, and the read-only "
                                  "workflows an add-on registers (workflow-rules.d prt_workflows) may")))
        elif "pull_request_target" in events and events - {"pull_request_target"}:
            problems.append(_P("wf-si-prt-split", path, f"{path}: pull_request_target shares a workflow with other "
                               f"triggers ({', '.join(sorted(events - {'pull_request_target'}))}): GitHub blocks "
                               "pull_request_target in public repositories by default and a blocked run fails to start "
                               f"as a whole; keep it alone in {SELF_IMPROVE_PR}"))
        if not harness_source and path.rsplit("/", 1)[-1] == SELF_IMPROVE:
            problems += self_improve_problems(path, doc)
        if doc.get("permissions", None) != {}:
            problems.append(_P("wf-top-permissions", path, f"{path}: top-level permissions must be {{}}"))
        problems += _top_check_write_problems(path, doc.get("permissions"))
        problems += injection_problems(path, doc)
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
    if harness_source:
        if pin_lookup is None and os.environ.get(RELEASE_CHECK_ENV, "").strip() == "1":
            pin_lookup = _release_lookup()
        if pin_lookup is not None:
            problems += release_pin_problems(files, harness_source, pin_lookup)   # a failed lookup raises: ERROR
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
    ("wf-si-prt-split", "pull_request_target shares a workflow"),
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
    # 4.0.0 (G-2): an untrusted event value pasted into a run: or github-script script.
    ("wf-expression-injection", "expression injection"),
    ("wf-yaml", "not valid YAML"),
    # 3.3.1 (G8): a caller passes another settings-dir than the base commit's callers.
    ("wf-settings-dir", "settings-dir"),
    # 3.3.1 (K1): a pull request whose title, body or commits hold a GitHub skip-CI marker.
    ("wf-skip-ci-marker", "GitHub would run no workflows on the merge commit"),
    # 4.0.0 (W1): a beta pin on the stable channel; the pin is not a published release (row 2); the
    # self-improvement workflow's own rules (harness repo).
    ("wf-harness-channel", "is a beta (pre-release) but"),
    ("wf-harness-release", "not a published harness release"),
    # 4.0.0-beta.5 (FR12-3): a pin older than the base commit's.
    ("wf-harness-downgrade", "older than the base"),
    ("wf-pin-check-caller", "the pin check caller"),
    ("wf-pin-check-caller", "could report the pin check's required check"),
    # 4.0.0-beta.5: reserved check names, an add-on's caller part, an add-on fragment that cannot be used.
    ("wf-reserved-name", "reserved check name"),
    ("wf-companion-caller", "jobs from harness/templates/caller/parts"),
    ("wf-registry", "fragment cannot be used"),
    ("wf-si-switch", "the self-improvement switch"),
    ("wf-si-untrusted", "pull request code or event text"),
    ("wf-si-ai-credential", "an AI job holds"),
    ("wf-si-write-secret", "outside the environment harness-self-improve"),
    ("wf-si-write-scope", "self-improve.yml may never hold"),
)


# WF-02, workflow hygiene: rules whose problem weakens one workflow but not the gate itself. Every
# other rule, and any problem no rule matches, is WF-01 (gate integrity, locked): fail closed.
WF_HYGIENE_RULES = frozenset({"wf-timeout", "wf-top-permissions", "wf-persist-credentials", "wf-action-unpinned",
                              "wf-docker-unpinned", "wf-reusable-unpinned", "wf-dependabot-drift",
                              "wf-expression-injection"})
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
