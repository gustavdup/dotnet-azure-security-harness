"""Workflow rules an add-on extends through fragments (core, 4.0.0-beta.5; open-core rule 5).

The core never names an add-on's workflows or jobs. An add-on adds them through two add-only
fragment folders in the harness folder:

  config/workflow-rules.d/*.yml   reserved check names, the canonical jobs that may carry them, and
                                  (harness repo only) pull_request_target workflows in the read-only
                                  shape. Read by WF-01 (guards), the pin check and the add-on.
  config/companion-calls.d/*.yml  companion workflows a gate caller must call at the same release,
                                  with the jobs of the add-on's caller part (templates/caller/parts/).
                                  Read by install-callers, WF-01 and the pin check. `optional: true`
                                  (4.0.0-beta.7, the core's beta run): a caller may leave the part out;
                                  when it holds any job of it, the same rules apply.

No fragment: the core rules alone apply (the three verdict names and the pin check's name are the
core's). A fragment that cannot be read, has an unknown key or repeats an id is a RegistryError, which
every caller treats as fail closed. A fragment can never remove or loosen a core rule.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

import yaml

RULES_DIR = "config/workflow-rules.d"
COMPANIONS_DIR = "config/companion-calls.d"

VERDICT_NAMES = ("Final verdict", "Branch verdict", "Draft verdict")
PIN_NAME = "Pin not older than the base"
CORE_RESERVED = VERDICT_NAMES + (PIN_NAME,)
HARNESS_CALLER = "gate.yml"        # the harness repo's own gate caller
PRODUCT_CALLER = "pr-gate.yml"     # a product repo's gate caller
WORKFLOWS_DIR = ".github/workflows"

_EXPR = re.compile(r"\$\{\{.*?\}\}", re.S)
_SHA_REF = re.compile(r"^([^@\s]+)/\.github/workflows/([^@\s/]+)@([0-9a-f]{40})$")
_FILE = re.compile(r"^[a-z0-9][a-z0-9._-]*\.ya?ml$")
_ID = re.compile(r"^[a-z0-9][a-z0-9-]*$")
# A harness version (as versions.HARNESS_VERSION; kept here so the integrity jobs import no more, M5).
_VERSION = re.compile(r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-beta\.([1-9][0-9]*))?$")

# The scopes that let a token report a check or a status (WF-01 wf-check-write and the lock's no-label set).
CHECK_WRITE_SCOPES = ("checks", "statuses")


def check_write_scopes(perms) -> str:
    """The check-reporting scopes a permissions value grants, as text; "" when none."""
    if isinstance(perms, str) and perms.strip().lower() == "write-all":
        return "permissions: write-all"
    if isinstance(perms, dict):
        return ", ".join(f"{s}: write" for s in CHECK_WRITE_SCOPES if str(perms.get(s, "")).strip().lower() == "write")
    return ""


class RegistryError(Exception):
    """A fragment cannot be used: fail closed."""


@dataclass(frozen=True)
class Canonical:
    file: str           # workflow file name
    where: str          # harness | product
    job: str            # job id
    names: tuple        # the reserved names it may carry
    exact: str | None   # its exact name (None: judged elsewhere, as the gate's verdict job)


@dataclass(frozen=True)
class Rules:
    reserved: tuple
    canonical: tuple
    prt_workflows: tuple


@dataclass(frozen=True)
class Companion:
    id: str
    caller: str         # the harness workflow the caller calls (pr-gate.yml)
    workflow: str       # the companion workflow, called at the same pin
    call_job: str       # the caller job that calls it
    part: str           # the caller part, relative to the harness folder
    from_: str          # the first release whose caller must call it
    optional: bool = False   # 4.0.0-beta.7: the caller may leave the whole part out (judged only when present)


CORE_CANONICAL = (
    Canonical(HARNESS_CALLER, "harness", "verdict", VERDICT_NAMES, None),
    Canonical(PRODUCT_CALLER, "product", "verdict", VERDICT_NAMES, None),
    Canonical("pin-check.yml", "harness", "pin-check", (PIN_NAME,), PIN_NAME),
)


def _home(home) -> Path:
    if home is not None:
        return Path(home)
    from . import paths
    return paths.home()


def _fragments(home, sub: str) -> list:
    d = _home(home) / sub
    if not d.is_dir():
        return []
    out = []
    for p in sorted(d.glob("*.yml")):
        try:
            doc = yaml.safe_load(p.read_text(encoding="utf-8"))
        except (OSError, yaml.YAMLError) as exc:
            raise RegistryError(f"{sub}/{p.name} cannot be read: {type(exc).__name__}") from None
        if not isinstance(doc, dict) or doc.get("version") != 1:
            raise RegistryError(f"{sub}/{p.name}: version must be 1")
        out.append((f"{sub}/{p.name}", doc))
    return out


def _names(where: str, v) -> tuple:
    if not isinstance(v, list) or not all(isinstance(x, str) and x.strip() for x in v):
        raise RegistryError(f"{where}: must be a list of names")
    return tuple(" ".join(x.split()) for x in v)


def load_rules(home=None) -> Rules:
    reserved = list(CORE_RESERVED)
    canon = list(CORE_CANONICAL)
    prt: list = []
    for where, doc in _fragments(home, RULES_DIR):
        bad = set(doc) - {"version", "reserved_names", "canonical_jobs", "prt_workflows"}
        if bad:
            raise RegistryError(f"{where}: unknown key(s) {', '.join(sorted(map(str, bad)))}")
        for n in _names(f"{where} reserved_names", doc.get("reserved_names") or []):
            if n.lower() in {r.lower() for r in reserved}:
                raise RegistryError(f"{where}: the reserved name {n!r} is already registered")
            reserved.append(n)
        for c in doc.get("canonical_jobs") or []:
            if not isinstance(c, dict) or set(c) - {"file", "where", "job", "names", "exact"}:
                raise RegistryError(f"{where}: a canonical job takes file, where, job, names and exact")
            f, w, j = str(c.get("file") or ""), str(c.get("where") or ""), str(c.get("job") or "")
            if not _FILE.match(f) or w not in ("harness", "product") or not j or not c.get("exact"):
                raise RegistryError(f"{where}: canonical job {j or '?'} needs a file name, where (harness or "
                                    "product), a job id and its exact name")
            if any((x.file, x.where, x.job) == (f, w, j) for x in canon):
                raise RegistryError(f"{where}: the canonical job {f}:{j} ({w}) is already registered")
            names = _names(f"{where} {j} names", c.get("names"))
            # A fragment may hand out only the names fragments register, never a core one (review of
            # #330, S3: a fragment can never loosen a core rule).
            core = [n for n in names if n.lower() in {r.lower() for r in CORE_RESERVED}]
            if core:
                raise RegistryError(f"{where}: canonical job {f}:{j} may not carry the core name {core[0]!r}")
            canon.append(Canonical(f, w, j, names, str(c["exact"])))
        for f in doc.get("prt_workflows") or []:
            if not isinstance(f, str) or not _FILE.match(f) or f in prt:
                raise RegistryError(f"{where}: prt_workflows takes distinct workflow file names")
            prt.append(f)
    for c in canon:
        unknown = [n for n in c.names if n.lower() not in {r.lower() for r in reserved}]
        if unknown:
            raise RegistryError(f"canonical job {c.file}:{c.job} names an unregistered name {unknown[0]!r}")
    return Rules(tuple(reserved), tuple(canon), tuple(prt))


def load_companions(home=None) -> tuple:
    out: list = []
    for where, doc in _fragments(home, COMPANIONS_DIR):
        if set(doc) - {"version", "companions"} or not isinstance(doc.get("companions"), dict):
            raise RegistryError(f"{where}: only version: 1 and companions: are allowed")
        for cid, c in doc["companions"].items():
            keys = {"caller", "workflow", "call_job", "part", "from"}
            if not isinstance(cid, str) or not _ID.match(cid) or not isinstance(c, dict) or set(c) - {"optional"} != keys:
                raise RegistryError(f"{where}: companion {cid!r} needs exactly {', '.join(sorted(keys))} "
                                    "(and optionally `optional: true`)")
            if "optional" in c and not isinstance(c["optional"], bool):
                raise RegistryError(f"{where}: companion {cid}: optional is true or false")
            if any(x.id == cid for x in out):
                raise RegistryError(f"{where}: the companion {cid} is already registered")
            if not (_FILE.match(str(c["caller"])) and _FILE.match(str(c["workflow"]))):
                raise RegistryError(f"{where}: companion {cid}: caller and workflow are workflow file names")
            part = str(c["part"])
            if part.startswith("/") or ".." in part.split("/") or not part.startswith("templates/caller/parts/"):
                raise RegistryError(f"{where}: companion {cid}: part must be under templates/caller/parts/")
            if not _VERSION.match(str(c["from"]).strip().removeprefix("v")):
                raise RegistryError(f"{where}: companion {cid}: from must be a harness version")
            out.append(Companion(cid, str(c["caller"]), str(c["workflow"]), str(c["call_job"]), part, str(c["from"]),
                                 c.get("optional") is True))
    return tuple(out)


def companion_workflows(home=None) -> tuple:
    """The workflow files every registered companion calls (empty without the add-on)."""
    return tuple(c.workflow for c in load_companions(home))


# ---------------------------------------------------------------- reserved names


def _name(v) -> str:
    return " ".join(str(v or "").split())


def load(text: str):
    try:
        doc = yaml.safe_load(text)
    except yaml.YAMLError:
        return None
    if not isinstance(doc, dict) or ("jobs" in doc and not isinstance(doc["jobs"], dict)):
        return None     # unreadable for the rules: the lock and INT-WORKFLOW fail it (M1)
    return doc


def _on(doc: dict):
    return doc.get("on", doc.get(True))


def events(doc: dict) -> set:
    on = _on(doc)
    return set(on) if isinstance(on, (dict, list)) else {on} if isinstance(on, str) else set()


def canonical(central: bool, rules: Rules) -> dict:
    """{(file name, job id): Canonical} for the harness repo (central) or a product repo."""
    where = "harness" if central else "product"
    return {(c.file, c.job): c for c in rules.canonical if c.where == where}


def reserved_in(name, reserved) -> list:
    """The reserved names a job name contains (literal) or could render as (expression)."""
    n = _name(name)
    if "${{" not in n:
        low = n.lower()
        return [r for r in reserved if r.lower() in low]
    parts = _EXPR.split(n)
    if len(parts) == 1:          # "${{" with no closing "}}": refuse
        return list(reserved)
    pattern = r".*".join(r"\s*".join(re.escape(w) for w in x.split(" ")) for x in parts)
    hits = [r for r in reserved if re.fullmatch(pattern, r, re.I)]
    # The quoted strings of the expression render as written ('Integrity verdict' in a || chain).
    quoted = " ".join(re.findall(r"'([^']*)'", n)).lower()
    hits += [r for r in reserved if r.lower() in quoted and r not in hits]
    return hits


def reserved_name_problems(files: dict, central: bool, rules: Rules | None = None) -> list:
    """Every job (path -> workflow text) that uses a reserved name outside its canonical job, and every
    canonical job not named exactly as registered."""
    rules = rules or load_rules()
    allowed = canonical(central, rules)
    out = []
    for path, text in sorted(files.items()):
        doc = load(text)
        if doc is None:
            continue
        fname = path.rsplit("/", 1)[-1]
        for jid, job in (doc.get("jobs") or {}).items():
            if not isinstance(job, dict):
                continue
            canon = allowed.get((fname, str(jid)))
            if canon is not None:
                # A canonical job is judged by its exact name only; the gate's `verdict` job by WF-01's
                # verdict rules (guards.verdict_problems).
                if canon.exact is not None and _name(job.get("name")) != _name(canon.exact):
                    out.append(f"{path}:{jid}: the canonical job must be named exactly {canon.exact!r}")
                elif canon.exact is None and not _is_verdict_name(job.get("name")):
                    # The gate's `verdict` job: its own names only, so the core's name expression or a
                    # plain one of them; never a name that could render an add-on's (review of #330, S3).
                    hits = reserved_in(job.get("name", ""), rules.reserved) if "name" in job else []
                    other = [h for h in hits if h.lower() not in {n.lower() for n in canon.names}]
                    if other:
                        out.append(f"{path}:{jid}: may carry only {', '.join(map(repr, canon.names))}, not "
                                   f"{', '.join(map(repr, other))}")
                continue
            hits = reserved_in(job.get("name", ""), rules.reserved) if "name" in job else []
            if hits:
                out.append(f"{path}:{jid}: uses the reserved check name(s) {', '.join(repr(h) for h in hits)}; "
                           "only the canonical job may (a second job could satisfy a required check)")
    return out


# The gate's `verdict` job name (templates/caller/pr-gate.yml, gate.yml); the call job id may differ.
VERDICT_NAME = ("${{ startsWith(needs.harness.outputs.verdict, 'draft-') && 'Draft verdict' || github.event_name == "
                "'pull_request' && github.event.pull_request.base.ref != github.event.repository.default_branch && "
                "'Branch verdict' || 'Final verdict' }}")
_NEEDS_VERDICT = re.compile(r"needs\.[A-Za-z_][A-Za-z0-9_-]*\.outputs\.verdict")


def _is_verdict_name(name) -> bool:
    return isinstance(name, str) and _name(_NEEDS_VERDICT.sub("needs.harness.outputs.verdict", name)) == _name(VERDICT_NAME)


def is_canonical(path: str, jid, job: dict, central: bool, rules: Rules | None = None) -> bool:
    """The job is a registered canonical job with its exact name (an add-on's verdict job)."""
    rules = rules or load_rules()
    c = canonical(central, rules).get((path.rsplit("/", 1)[-1], str(jid)))
    return c is not None and c.exact is not None and _name(job.get("name", "")) == _name(c.exact)


# ---------------------------------------------------------------- pull_request_target


_HEAD_RUN = re.compile(r"refs/pull/|gh\s+pr\s+checkout|pull_request\.head\.|github\.head_ref|merge_commit_sha"
                       r"|\bpull/[^/\s]+/(?:head|merge)\b")


def prt_checkout_problems(files: dict) -> list:
    """A pull_request_target workflow that checks out or fetches the pull request's code. Every string of
    each step is read (run, env, with), so a head sha passed through env counts too (review of #330, S2).
    A local reusable workflow it calls is not followed (open, listed in harness/docs/INTEGRITY.md)."""
    out = []
    for path, text in sorted(files.items()):
        doc = load(text)
        if doc is None or "pull_request_target" not in events(doc):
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
                if _HEAD_RUN.search(yaml.safe_dump(step)):
                    out.append(f"{path}:{jid}: step {i + 1} reaches pull request code under pull_request_target")
    return out


def prt_readonly_shape(doc: dict, name: str = "workflow") -> list:
    """What keeps a registered pull_request_target workflow (prt_workflows) from the read-only shape
    ([] when it has it): pull_request_target alone, top-level permissions {}, every job a plain job
    with read-only permissions, no secret, no checkout or fetch of pull request code."""
    why = []
    if events(doc) != {"pull_request_target"}:
        why.append("it runs on more than pull_request_target")
    if doc.get("permissions", None) != {}:
        why.append("top-level permissions are not {}")
    jobs = doc.get("jobs") or {}
    if not isinstance(jobs, dict) or not jobs:
        why.append("it has no jobs")
        jobs = {}
    for jname, job in jobs.items():
        if not isinstance(job, dict) or "uses" in job:
            why.append(f"job {jname} is not a plain job")
            continue
        perms = job.get("permissions")
        if not isinstance(perms, dict) or any(str(v).strip().lower() != "read" for v in perms.values()):
            why.append(f"job {jname} holds more than read permissions")
    text = yaml.safe_dump(doc)
    if re.search(r"\bsecrets\b", text):
        why.append("it uses a secret")
    if prt_checkout_problems({name: text}):
        why.append("it checks out or fetches pull request code")
    return why


# ---------------------------------------------------------------- companion calls


def part_jobs(part_text: str) -> dict:
    doc = load(part_text)
    jobs = (doc or {}).get("jobs")
    if not isinstance(jobs, dict) or not jobs:
        raise RegistryError("the caller part has no jobs")
    return jobs


def compose(name: str, text: str, home=None) -> str:
    """A caller template with the jobs of every registered part for it appended (install-callers)."""
    for c in load_companions(home):
        if c.caller != name:
            continue
        part = (_home(home) / c.part).read_text(encoding="utf-8")
        body = part[part.index("\njobs:\n") + len("\njobs:\n"):] if "\njobs:\n" in part else ""
        if not body.strip():
            raise RegistryError(f"{c.part} has no jobs")
        text = text.rstrip("\n") + "\n\n" + body.rstrip("\n") + "\n"
    return text


def gate_call(doc: dict, gate_workflow: str = PRODUCT_CALLER) -> tuple:
    """(job id, owner/repo, sha) of the caller's call of the gate workflow, or ('', '', '')."""
    for jid, job in (doc.get("jobs") or {}).items():
        if isinstance(job, dict):
            m = _SHA_REF.match(str(job.get("uses") or "").strip())
            if m and m.group(2) == gate_workflow:
                return str(jid), m.group(1), m.group(3)
    return "", "", ""


GATE_JOB = "harness"     # the core template's gate call job id (the template's jobs read needs.harness.)


def gate_call_ids(doc: dict, gate_workflow: str = PRODUCT_CALLER, source: str | None = None,
                  sha: str | None = None) -> list:
    """Every job id that calls the gate workflow at a release commit with no `if:` (of source, at sha,
    each when given). A plain job, or a call with an `if:`, is no gate call (review of #330, N2)."""
    out = []
    for jid, job in (doc.get("jobs") or {}).items():
        if not isinstance(job, dict) or "if" in job:
            continue
        m = _SHA_REF.match(str(job.get("uses") or "").strip())
        if not m or m.group(2) != gate_workflow:
            continue
        if source and m.group(1).lower() != source.lower():
            continue
        if sha and m.group(3) != sha:
            continue
        out.append(str(jid))
    return out


def _needs(job) -> list:
    n = job.get("needs") if isinstance(job, dict) else None
    return [n] if isinstance(n, str) else [str(x) for x in (n or [])]


def _strip_uses(job: dict) -> dict:
    """The call job without `uses` and without its settings-dir (the repo's own folder; it must equal the
    gate call's, checked on its own: review of #330, S4)."""
    j = dict(job)
    j.pop("uses", None)
    if isinstance(j.get("with"), dict):
        j["with"] = {k: v for k, v in j["with"].items() if k != "settings-dir"}
    return j


def _settings_dir(job) -> str:
    w = job.get("with") if isinstance(job, dict) and isinstance(job.get("with"), dict) else {}
    return str(w.get("settings-dir") or ".harness").strip()


# The top-level keys a gate caller may hold (review of #330, M4). Workflow-level `env` (BASH_ENV, ENV,
# PYTHON*, LD_*), `defaults` (run.shell) and the like change how every job's steps run, the verdict
# jobs' included, while each job still equals the template; so they are refused, not compared.
CALLER_TOP_KEYS = frozenset({"name", "run-name", "on", True, "permissions", "concurrency", "jobs"})


def caller_shape_problems(caller_text: str) -> list:
    """Messages for a gate caller's workflow-level keys outside CALLER_TOP_KEYS (core: WF-01's verdict
    rule, the pin check and the add-on's companion rule)."""
    doc = load(caller_text)
    if doc is None:
        return ["the gate caller is not readable YAML (a mapping with a jobs mapping)"]
    extra = sorted(("on" if k is True else str(k)) for k in doc if k not in CALLER_TOP_KEYS)
    return [f"workflow-level `{k}` changes how every job of the gate caller runs, the verdict jobs' included; "
            f"remove it (allowed at the top: name, run-name, on, permissions, concurrency, jobs)" for k in extra]


def companion_problems(caller_text: str, part_text: str, comp: Companion, source: str | None = None,
                       sha: str | None = None) -> list:
    """[(finding id, message)] for a caller against one companion's part.
    companion_not_called: no call_job calling the companion workflow at a release commit;
    companion_pin_differs: the companion is called at another repo or sha than the gate workflow;
    companion_shape: a part job is missing or differs from the part (YAML parse, comments ignored;
    the call job's `uses` is the pin rule's), or the caller has workflow-level keys that change how
    the part's jobs run (caller_shape_problems). source and sha (the pin check: the judged gate pin):
    the companion must be called at exactly that repo and commit, whatever other gate call the caller
    holds (review of #330, S1). An optional companion (4.0.0-beta.7) whose part the caller holds no job of
    gives no finding."""
    doc = load(caller_text)
    try:
        pjobs = part_jobs(part_text)
    except RegistryError:
        return [("companion_shape", f"the {comp.id} caller part cannot be read")]
    if doc is None:
        return [("companion_not_called", "the gate caller is not readable YAML")]
    gid, owner_repo, gsha = gate_call(doc, comp.caller)
    jobs = doc.get("jobs") or {}
    if comp.optional and not (set(pjobs) & set(jobs)):
        return []       # an optional part the caller left out entirely (4.0.0-beta.7)
    out = [("companion_shape", m) for m in caller_shape_problems(caller_text)]
    job = jobs.get(comp.call_job)
    m = _SHA_REF.match(str((job or {}).get("uses") or "").strip()) if isinstance(job, dict) else None
    if not isinstance(job, dict) or not m or m.group(2) != comp.workflow:
        out.append(("companion_not_called", f"no `{comp.call_job}` job calling {comp.workflow} at a release commit"))
    elif source is not None and sha is not None:
        if (m.group(1).lower(), m.group(3)) != (source.lower(), sha):
            out.append(("companion_pin_differs", f"{comp.workflow} is called at {m.group(1)}@{m.group(3)[:12]}, "
                                                 f"the gate at {source}@{sha[:12]}; both must be the same release"))
    elif not gid:
        out.append(("companion_not_called", f"no {comp.caller} call at a release commit to compare the {comp.workflow} pin with"))
    elif (m.group(1).lower(), m.group(3)) != (owner_repo.lower(), gsha):
        out.append(("companion_pin_differs", f"{comp.workflow} is called at {m.group(1)}@{m.group(3)[:12]}, "
                                             f"{comp.caller} at {owner_repo}@{gsha[:12]}; both must be the same release"))
    # The jobs the part reads (needs) outside itself: `verdict`, and the gate call the part names
    # (`harness`). That one must be the pinned gate call: a plain job with that id and an output that
    # says pass would feed the part's verdict job (review of #330, N2).
    calls = gate_call_ids(doc, comp.caller, source, sha)
    outside = sorted({n for pj in pjobs.values() for n in _needs(pj)} - set(pjobs) - {"verdict"})
    for n in outside:
        if n not in calls:
            out.append(("companion_shape", f"`{n}` must be the {comp.caller} call at the release commit (no if:); "
                                           "the part's jobs read its outputs"))
    for jid, pjob in pjobs.items():
        have = jobs.get(jid)
        if not isinstance(have, dict):
            if jid != comp.call_job:
                out.append(("companion_shape", f"no `{jid}` job"))
            continue
        if jid == comp.call_job:
            if isinstance(pjob, dict) and _strip_uses(have) != _strip_uses(pjob):
                out.append(("companion_shape", f"the `{jid}` job differs from the {comp.id} part (other than uses)"))
            gates = {_settings_dir(jobs[g]) for g in calls}
            if gates and gates != {_settings_dir(have)}:
                out.append(("companion_shape", f"the `{jid}` job passes settings-dir {_settings_dir(have)!r}, the gate "
                                               f"call {', '.join(map(repr, sorted(gates)))}"))
        elif have != pjob:
            out.append(("companion_shape", f"the `{jid}` job differs from the {comp.id} part"))
    return out


def head_workflows(tree: Path) -> dict:
    """{repo path: text} for every workflow file in a tree (read as data, never run)."""
    d = Path(tree) / WORKFLOWS_DIR
    out = {}
    if d.is_dir():
        for p in sorted(d.iterdir()):
            if p.suffix in (".yml", ".yaml") and p.is_file() and not p.is_symlink():
                out[f"{WORKFLOWS_DIR}/{p.name}"] = p.read_text(encoding="utf-8", errors="replace")
    return out
