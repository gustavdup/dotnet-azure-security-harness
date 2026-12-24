"""INT-WORKFLOW and the workflow rules the Integrity lock, WF-01 and the pin check share (beta.5, PR A).

Rules (one function each, used by all four callers so they never judge differently):
  reserved_name_problems   no job outside the canonical ones uses a reserved check name (spec 0.3),
                           or a name containing one, case-insensitive; an expression name that could
                           render as one counts too
  write_scope_problems     no `checks: write`, `statuses: write` or `write-all`, top level or job level
  prt_checkout_problems    a pull_request_target workflow never checks out or fetches head code
  caller_integrity_problems  a product caller holds the `integrity` job calling integrity.yml at the
                           same pin as the pr-gate call, and the template's `integrity-verdict` job
  settings_dir_problems    the head caller's integrity settings-dir equals the base caller's
The first three are the lock's "cannot be accepted" set (SM3).
"""
from __future__ import annotations

import re
from pathlib import Path

import yaml

from .result import FAIL, PASS, Row

CHECK_ID = "INT-WORKFLOW"

VERDICT_NAMES = ("Final verdict", "Branch verdict", "Draft verdict")
INTEGRITY_NAMES = ("Integrity verdict", "Branch integrity verdict", "Draft integrity verdict")
LOCK_NAME = "Integrity files unchanged (base branch)"
PIN_NAME = "Pin not older than the base"
RESERVED = VERDICT_NAMES + INTEGRITY_NAMES + (LOCK_NAME, PIN_NAME)

INTEGRITY_VERDICT_NAME = ("${{ github.event.pull_request.draft && 'Draft integrity verdict' || "
                          "github.event.pull_request.base.ref != github.event.repository.default_branch && "
                          "'Branch integrity verdict' || 'Integrity verdict' }}")
INTEGRITY_JOB = "integrity"
INTEGRITY_VERDICT_JOB = "integrity-verdict"
INTEGRITY_WORKFLOW = "integrity.yml"
LOCK_WORKFLOW = "integrity-lock.yml"
LOCK_JOB = "lock"
PIN_WORKFLOW = "pin-check.yml"
PIN_JOB = "pin-check"
HARNESS_CALLER = "gate.yml"        # the harness repo's own gate caller
PRODUCT_CALLER = "pr-gate.yml"     # a product repo's gate caller (harness/templates/caller/pr-gate.yml)
WORKFLOWS_DIR = ".github/workflows"
_EXPR = re.compile(r"\$\{\{.*?\}\}", re.S)
_SHA_REF = re.compile(r"^([^@\s]+)/\.github/workflows/([^@\s/]+)@([0-9a-f]{40})$")


def _on(doc: dict):
    return doc.get("on", doc.get(True))


def _events(doc: dict) -> set:
    on = _on(doc)
    return set(on) if isinstance(on, (dict, list)) else {on} if isinstance(on, str) else set()


def _name(v) -> str:
    return " ".join(str(v or "").split())


def load(text: str):
    try:
        doc = yaml.safe_load(text)
    except yaml.YAMLError:
        return None
    return doc if isinstance(doc, dict) else None


def canonical(central: bool) -> dict:
    """{(file name, job id): (the reserved names it may carry, its exact name)}."""
    gate = HARNESS_CALLER if central else PRODUCT_CALLER
    out = {(gate, INTEGRITY_VERDICT_JOB): (INTEGRITY_NAMES, INTEGRITY_VERDICT_NAME),
           (gate, "verdict"): (VERDICT_NAMES, None)}      # the verdict job's shape is WF-01's (guards.verdict_problems)
    if central:
        out[(LOCK_WORKFLOW, LOCK_JOB)] = ((LOCK_NAME,), LOCK_NAME)
        out[(PIN_WORKFLOW, PIN_JOB)] = ((PIN_NAME,), PIN_NAME)
    return out


def reserved_in(name) -> list:
    """The reserved names a job name contains (literal) or could render as (expression)."""
    n = _name(name)
    if "${{" not in n:
        low = n.lower()
        return [r for r in RESERVED if r.lower() in low]
    parts = _EXPR.split(n)
    if len(parts) == 1:          # "${{" with no closing "}}": refuse
        return list(RESERVED)
    lits = [p for p in parts]
    pattern = r".*".join(r"\s*".join(re.escape(w) for w in x.split(" ")) for x in lits)
    hits = [r for r in RESERVED if re.fullmatch(pattern, r, re.I)]
    # The literal text of the expression itself (quoted strings): 'Integrity verdict' inside a
    # format() or a || chain renders as written.
    quoted = " ".join(re.findall(r"'([^']*)'", n)).lower()
    hits += [r for r in RESERVED if r.lower() in quoted and r not in hits]
    return hits


def reserved_name_problems(files: dict, central: bool) -> list:
    """Every job in every workflow (path -> text) that uses a reserved name outside its canonical job."""
    allowed = canonical(central)
    out = []
    for path, text in sorted(files.items()):
        doc = load(text)
        if doc is None:
            continue
        fname = path.rsplit("/", 1)[-1]
        for jid, job in (doc.get("jobs") or {}).items():
            if not isinstance(job, dict):
                continue
            hits = reserved_in(job.get("name", "")) if "name" in job else []
            canon = allowed.get((fname, str(jid)))
            if canon is not None:
                # A canonical job is judged by its exact name only (the "could render as" test is for
                # every other job). The gate's `verdict` job is WF-01's (guards.verdict_problems).
                exact = canon[1]
                if exact is not None and _name(job.get("name")) != _name(exact):
                    out.append(f"{path}:{jid}: the canonical job must be named exactly {exact!r}")
                continue
            if hits:
                out.append(f"{path}:{jid}: uses the reserved check name(s) {', '.join(repr(h) for h in hits)}; "
                           "only the canonical job may (a second job could satisfy a required check)")
    return out


def write_scope_problems(files: dict) -> list:
    """checks: write, statuses: write or write-all anywhere (top level or a job)."""
    from .. import guards
    out = []
    for path, text in sorted(files.items()):
        doc = load(text)
        if doc is None:
            continue
        what = guards._check_write_scopes(doc.get("permissions"))
        if what:
            out.append(f"{path}: top-level {what}")
        for jid, job in (doc.get("jobs") or {}).items():
            if isinstance(job, dict):
                what = guards._check_write_scopes(job.get("permissions"))
                if what:
                    out.append(f"{path}:{jid}: {what}")
    return out


_HEAD_RUN = re.compile(r"refs/pull/|gh\s+pr\s+checkout|pull_request\.head\.|github\.head_ref|merge_commit_sha")


def prt_checkout_problems(files: dict) -> list:
    """A pull_request_target workflow that checks out or fetches the pull request's code."""
    out = []
    for path, text in sorted(files.items()):
        doc = load(text)
        if doc is None or "pull_request_target" not in _events(doc):
            continue
        for jid, job in (doc.get("jobs") or {}).items():
            if not isinstance(job, dict):
                continue
            for i, step in enumerate(job.get("steps") or []):
                if not isinstance(step, dict):
                    continue
                uses = str(step.get("uses") or "")
                w = step.get("with") or {}
                if uses.split("@")[0].lower() == "actions/checkout" and isinstance(w, dict) and (
                        "ref" in w or "repository" in w):
                    out.append(f"{path}:{jid}: step {i + 1} checks out with ref or repository under pull_request_target")
                if _HEAD_RUN.search(str(step.get("run") or "")):
                    out.append(f"{path}:{jid}: step {i + 1} fetches pull request code under pull_request_target")
    return out


def unacceptable(files: dict, central: bool) -> list:
    """The lock's SM3 set: problems no label can accept."""
    return reserved_name_problems(files, central) + write_scope_problems(files) + prt_checkout_problems(files)


def _gate_call(doc: dict) -> tuple:
    """(job id, owner/repo, sha) of the caller's pr-gate.yml call, or ('', '', '')."""
    for jid, job in (doc.get("jobs") or {}).items():
        if isinstance(job, dict):
            m = _SHA_REF.match(str(job.get("uses") or "").strip())
            if m and m.group(2) == "pr-gate.yml":
                return str(jid), m.group(1), m.group(3)
    return "", "", ""


def _strip_uses(job: dict) -> dict:
    j = dict(job)
    j.pop("uses", None)
    return j


def caller_integrity_problems(caller_text: str, template_text: str) -> list:
    """[(finding id, message)] for a product caller (head pr-gate.yml) against the template's two jobs.
    integrity_not_called: no `integrity` job calling integrity.yml (or no pr-gate call to compare);
    integrity_pin_differs: integrity.yml at another repo or sha than pr-gate.yml;
    integrity_shape: either job differs from the template after YAML parse (comments ignored)."""
    doc, tpl = load(caller_text), load(template_text)
    if tpl is None:
        return [("integrity_shape", "the harness template caller cannot be read")]
    if doc is None:
        return [("integrity_not_called", "the gate caller is not readable YAML")]
    gid, owner_repo, sha = _gate_call(doc)
    jobs = doc.get("jobs") or {}
    tjobs = tpl.get("jobs") or {}
    out = []
    job = jobs.get(INTEGRITY_JOB)
    m = _SHA_REF.match(str((job or {}).get("uses") or "").strip()) if isinstance(job, dict) else None
    if not isinstance(job, dict) or not m or m.group(2) != INTEGRITY_WORKFLOW:
        out.append(("integrity_not_called", f"no `{INTEGRITY_JOB}` job calling {INTEGRITY_WORKFLOW} at a release commit"))
    elif not gid:
        out.append(("integrity_not_called", "no pr-gate.yml call at a release commit to compare the integrity pin with"))
    elif (m.group(1).lower(), m.group(3)) != (owner_repo.lower(), sha):
        out.append(("integrity_pin_differs", f"{INTEGRITY_WORKFLOW} is called at {m.group(1)}@{m.group(3)[:12]}, "
                                             f"pr-gate.yml at {owner_repo}@{sha[:12]}; both must be the same release"))
    if isinstance(job, dict) and isinstance(tjobs.get(INTEGRITY_JOB), dict):
        if _strip_uses(job) != _strip_uses(tjobs[INTEGRITY_JOB]):
            out.append(("integrity_shape", f"the `{INTEGRITY_JOB}` job differs from the template (other than uses)"))
    v = jobs.get(INTEGRITY_VERDICT_JOB)
    if not isinstance(v, dict):
        out.append(("integrity_shape", f"no `{INTEGRITY_VERDICT_JOB}` job"))
    elif v != tjobs.get(INTEGRITY_VERDICT_JOB):
        out.append(("integrity_shape", f"the `{INTEGRITY_VERDICT_JOB}` job differs from the template"))
    return out


def settings_dir_of(caller_text: str | None) -> str | None:
    """The settings-dir the caller's integrity job passes (else its pr-gate call's); None: no caller."""
    doc = load(caller_text) if caller_text else None
    if doc is None:
        return None
    jobs = doc.get("jobs") or {}
    for jid in (INTEGRITY_JOB, _gate_call(doc)[0]):
        job = jobs.get(jid) if jid else None
        if isinstance(job, dict) and isinstance(job.get("with"), dict) and "settings-dir" in job["with"]:
            return str(job["with"]["settings-dir"])
    return None


def settings_dir_problems(head_text: str | None, base_text: str | None) -> tuple:
    """(problems, notice). A base without a caller is the first integrity run: a notice, no problem."""
    base = settings_dir_of(base_text)
    if base is None:
        return [], "first integrity run: the base branch has no gate caller to compare with"
    head = settings_dir_of(head_text)
    if head != base:
        return [f"the caller's settings-dir is {head!r}; the base branch's is {base!r}"], ""
    return [], ""


def head_workflows(tree: Path) -> dict:
    """{repo path: text} for every workflow file in a tree (read as data, never run)."""
    d = Path(tree) / WORKFLOWS_DIR
    out = {}
    if d.is_dir():
        for p in sorted(d.iterdir()):
            if p.suffix in (".yml", ".yaml") and p.is_file() and not p.is_symlink():
                out[f"{WORKFLOWS_DIR}/{p.name}"] = p.read_text(encoding="utf-8", errors="replace")
    return out


def template_text() -> str:
    from .. import paths
    return (paths.home() / "templates" / "caller" / PRODUCT_CALLER).read_text(encoding="utf-8")


def run(ctx) -> list:
    """INT-WORKFLOW for every pull request (binds everyone)."""
    files = head_workflows(ctx.head_tree)
    problems = unacceptable(files, ctx.central)
    notice = ""
    if not ctx.central:
        caller = f"{WORKFLOWS_DIR}/{PRODUCT_CALLER}"
        head_text = files.get(caller)
        problems += [f"{caller}: {msg} ({fid})" for fid, msg in caller_integrity_problems(head_text or "", template_text())]
        base_path = Path(ctx.base_tree) / caller
        base_text = base_path.read_text(encoding="utf-8", errors="replace") if base_path.is_file() else None
        more, notice = settings_dir_problems(head_text, base_text)
        problems += [f"{caller}: {m}" for m in more]
    if problems:
        return [Row(CHECK_ID, FAIL, f"{len(problems)} workflow problem(s)", problems)]
    return [Row(CHECK_ID, PASS, f"notice: {notice}" if notice else f"{len(files)} workflow(s) checked")]
