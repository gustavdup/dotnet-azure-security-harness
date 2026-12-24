"""INT-WORKFLOW and the add-on side of the shared workflow rules (beta.5, PR A).

The rules themselves are the core's (harnesslib/wfregistry.py), extended by this add-on's fragments
(config/workflow-rules.d/addon-integrity.yml, config/companion-calls.d/addon-integrity.yml), so WF-01,
the pin check, the Integrity lock and INT-WORKFLOW never judge differently:
  reserved_name_problems   no job outside the canonical ones uses a reserved check name (spec 0.3)
  write_scope_problems     no `checks: write`, `statuses: write` or `write-all` (the core's ban)
  prt_checkout_problems    a pull_request_target workflow never checks out or fetches head code
  caller_integrity_problems  a product caller runs addon-integrity.yml at the gate's pin with the part's jobs
  settings_dir_problems    the head caller's integrity settings-dir equals the base caller's
The first three are the lock's "cannot be accepted" set (SM3).
"""
from __future__ import annotations

from pathlib import Path

from .. import wfregistry as reg
from ..wfregistry import PRODUCT_CALLER, WORKFLOWS_DIR, head_workflows, load, prt_checkout_problems  # noqa: F401
from .result import FAIL, PASS, Row

CHECK_ID = "INT-WORKFLOW"
COMPANION_ID = "addon-integrity"

INTEGRITY_VERDICT_NAME = ("${{ github.event_name != 'pull_request' && 'Integrity checks (pull requests only)' || "
                          "(startsWith(needs.harness.outputs.verdict, 'draft-') || github.event.pull_request.draft) && "
                          "'Draft integrity verdict (base checked)' || "
                          "github.event.pull_request.base.ref != github.event.repository.default_branch && "
                          "'Branch integrity verdict (base checked)' || 'Integrity verdict (base checked)' }}")
INTEGRITY_JOB = "integrity"
INTEGRITY_VERDICT_JOB = "integrity-verdict"
INTEGRITY_WORKFLOW = "addon-integrity.yml"
LOCK_WORKFLOW = "addon-integrity-lock.yml"
LOCK_JOB = "lock"


def reserved_in(name) -> list:
    return reg.reserved_in(name, reg.load_rules().reserved)


def reserved_name_problems(files: dict, central: bool) -> list:
    return reg.reserved_name_problems(files, central)


def write_scope_problems(files: dict) -> list:
    """checks: write, statuses: write or write-all anywhere (top level or a job)."""
    out = []
    for path, text in sorted(files.items()):
        doc = load(text)
        if doc is None:
            continue
        what = reg.check_write_scopes(doc.get("permissions"))
        if what:
            out.append(f"{path}: top-level {what}")
        for jid, job in (doc.get("jobs") or {}).items():
            if isinstance(job, dict):
                what = reg.check_write_scopes(job.get("permissions"))
                if what:
                    out.append(f"{path}:{jid}: {what}")
    return out


def unreadable_problems(files: dict) -> list:
    """A workflow file the rules below cannot read (review of #330, M1). PyYAML refuses some text GitHub
    runs (a plain `=`, for example), and a rule that skips such a file passes it. Like WF-01's wf-yaml,
    it is a problem: a person makes it readable."""
    out = []
    for path, text in sorted(files.items()):
        doc = load(text)
        if doc is None:
            out.append(f"{path}: not readable YAML (a mapping with a jobs mapping): the rules cannot judge it; "
                       "a person fixes it")
            continue
        jobs = doc.get("jobs")
        if not isinstance(jobs, dict):
            out.append(f"{path}: jobs is not a mapping: the rules cannot judge it")
            continue
        out += [f"{path}:{jid}: the job is not a mapping: the rules cannot judge it"
                for jid, job in jobs.items() if not isinstance(job, dict)]
    return out


def unacceptable(files: dict, central: bool) -> list:
    """The lock's SM3 set: problems no label can accept."""
    return (unreadable_problems(files) + reserved_name_problems(files, central) + write_scope_problems(files)
            + prt_checkout_problems(files))


def companion() -> reg.Companion:
    for c in reg.load_companions():
        if c.id == COMPANION_ID:
            return c
    raise reg.RegistryError(f"the {COMPANION_ID} companion fragment is missing")


def part_text() -> str:
    from .. import paths
    return (paths.home() / companion().part).read_text(encoding="utf-8")


def caller_integrity_problems(caller_text: str, part: str | None = None) -> list:
    """[(finding id, message)] for a product caller against this add-on's caller part (companion rule),
    and the core rules the pin check also holds (review of #330, N2): the job `harness` calls this
    harness's source (paths.source(), when the image names it) and the `verdict` job is this release's."""
    from .. import paths
    source = paths.source() or None
    out = reg.companion_problems(caller_text, part if part is not None else part_text(), companion(), source=source)
    doc = load(caller_text)
    tpl = load((paths.home() / "templates" / "caller" / PRODUCT_CALLER).read_text(encoding="utf-8"))
    want = ((tpl or {}).get("jobs") or {}).get("verdict")
    if doc is not None and isinstance(want, dict) and (doc.get("jobs") or {}).get("verdict") != want:
        out.append(("companion_shape", "the `verdict` job differs from this release's caller template"))
    return out


def settings_dirs_of(caller_text: str | None):
    """{the settings-dir of every gate call (".harness" when it passes none) and of the integrity job}, or
    None when there is no readable caller (review of #330, S4: the gate call's value is the one compared)."""
    doc = load(caller_text) if caller_text else None
    if doc is None:
        return None
    jobs = doc.get("jobs") or {}
    out = set()
    for jid in reg.gate_call_ids(doc):
        w = jobs[jid].get("with") if isinstance(jobs[jid].get("with"), dict) else {}
        out.add(str(w.get("settings-dir") or ".harness").strip())
    job = jobs.get(INTEGRITY_JOB)
    if isinstance(job, dict) and isinstance(job.get("with"), dict) and "settings-dir" in job["with"]:
        out.add(str(job["with"]["settings-dir"]).strip())
    return out or None


def settings_dir_of(caller_text: str | None) -> str | None:
    """The one settings-dir of the caller, "" when its gate calls and integrity job disagree, None: no caller."""
    dirs = settings_dirs_of(caller_text)
    if dirs is None:
        return None
    return next(iter(dirs)) if len(dirs) == 1 else ""


def settings_dir_problems(head_text: str | None, base_text: str | None) -> tuple:
    """(problems, notice). A base without a caller is the first integrity run: a notice, no problem."""
    base = settings_dir_of(base_text)
    if base is None:
        return [], "first integrity run: the base branch has no gate caller to compare with"
    head = settings_dir_of(head_text)
    if head == "":
        return [f"the gate call and the integrity job pass different settings-dir values ({', '.join(sorted(settings_dirs_of(head_text)))})"], ""
    if head != base:
        return [f"the caller's settings-dir is {head!r}; the base branch's is {base!r}"], ""
    return [], ""


def run(ctx) -> list:
    """INT-WORKFLOW for every pull request (binds everyone)."""
    files = head_workflows(ctx.head_tree)
    problems = unacceptable(files, ctx.central)
    notice = ""
    if not ctx.central:
        caller = f"{WORKFLOWS_DIR}/{PRODUCT_CALLER}"
        head_text = files.get(caller)
        problems += [f"{caller}: {msg} ({fid})" for fid, msg in caller_integrity_problems(head_text or "")]
        base_path = Path(ctx.base_tree) / caller
        base_text = base_path.read_text(encoding="utf-8", errors="replace") if base_path.is_file() else None
        more, notice = settings_dir_problems(head_text, base_text)
        problems += [f"{caller}: {m}" for m in more]
    if problems:
        return [Row(CHECK_ID, FAIL, f"{len(problems)} workflow problem(s)", problems)]
    return [Row(CHECK_ID, PASS, f"notice: {notice}" if notice else f"{len(files)} workflow(s) checked")]
