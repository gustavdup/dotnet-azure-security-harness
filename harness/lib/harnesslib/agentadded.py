"""What a self-improvement agent adds starts as block-new (owner decision 23 Dec 2026, DECISIONS-4.0 D14).

Every check, rule or code scanning job a self-improvement task adds enters as block-new: a finding in
code the pull request changes (a new finding) blocks at once; a finding in code that was already there
(backlog) only warns until `backlog_blocks_from`, BACKLOG_DAYS (56) days after `added`, and from that
date it counts like any other finding of its kind ("a normal check like all the others"). No commit is
needed on that day.

The dates live in one registry, harness/config/agent-added.yml, read from the harness's own config only
(never a product repo's settings folder):

    version: 1
    checks:   # a new check id: its default mode is block-new with this backlog date
      - { check: PR-12, added: 2026-12-23, backlog_blocks_from: 2027-02-17, issue: 301 }
    rules:    # a new rule inside an existing check (Semgrep rule id, Checkov HX_ id)
      - { check: PR-05, rule: harness-abp-example, added: 2026-12-23, backlog_blocks_from: 2027-02-17 }
    scans:    # a code scanning job an agent added to a workflow
      - { workflow: .github/workflows/scan-more.yml, languages: [lang-a], added: 2026-12-23,
          backlog_blocks_from: 2027-02-17, issue: 302 }

An agent writes exactly added + 56 days (the push guard and HX-BOTPR refuse anything else, and refuse a
change to an entry that exists). A person may set any date with a reviewed change; an entry whose date
is later than added + 56 days (stretched) needs an `owner:`, and every nightly lists it (nightly_notes),
so a postponed check is never silent. From FLIP_NOTICE_DAYS (14) before a date the nightly warns too.

Secret detection rules (Gitleaks) are never an agent's change at all (agent-locked paths), so they have
no window here.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import date, timedelta
from pathlib import Path

import yaml

from . import policy as P

FILE_NAME = "agent-added.yml"
FILE_REL = f"harness/config/{FILE_NAME}"
BACKLOG_DAYS = 56
NOTICE_DAYS = 14
VIA = "agent-added"        # the `via` of a finding in a rule's window (aggregate: window announcements)
SECTIONS = ("checks", "rules", "scans")
_KEYS = {
    "checks": {"check", "added", "backlog_blocks_from", "issue", "owner", "note"},
    "rules": {"check", "rule", "added", "backlog_blocks_from", "issue", "owner", "note"},
    "scans": {"workflow", "languages", "added", "backlog_blocks_from", "issue", "owner", "note"},
}
_REQUIRED = {"checks": ("check",), "rules": ("check", "rule"), "scans": ("workflow", "languages")}
CHECKOV_CUSTOM = "harness/github/pr-gate/pr-07-checkov/custom-checks/"   # agentpaths.norm form (lower case)
LOCKED_RULES_REL = "harness/config/locked-rules.yml"
# The id an agent may give a new rule (SEC7-1). Semgrep reports a finding under the last dotted part of
# its rule id and the community packs (fetched live, never listed here) use plain names, so an agent's
# Semgrep rule must be harness-<name> (no dot): it can never equal a community rule's last part.
AGENT_SEMGREP_ID = re.compile(r"^harness-[a-z0-9][a-z0-9-]*$")
AGENT_CHECKOV_ID = re.compile(r"^HX_[A-Z0-9_]+$")
_ANY_ID_TEXT = re.compile(r'\bid\s*[=:]\s*["\']([A-Za-z0-9_.-]+)["\']')   # base ids, text form (a superset)


def window_dates(today: date) -> tuple[date, date]:
    """(added, backlog_blocks_from) for an entry an agent writes today."""
    return today, today + timedelta(days=BACKLOG_DAYS)


@dataclass(frozen=True)
class Entry:
    kind: str                      # checks | rules | scans
    added: date
    backlog_blocks_from: date
    check: str = ""
    rule: str = ""
    workflow: str = ""
    languages: tuple = ()
    issue: int | None = None
    owner: str = ""

    def targets(self) -> list[tuple]:
        if self.kind == "checks":
            return [("checks", self.check)]
        if self.kind == "rules":
            return [("rules", self.check, self.rule)]
        return [("scans", self.workflow, lang) for lang in self.languages]

    @property
    def name(self) -> str:
        if self.kind == "checks":
            return f"check {self.check}"
        if self.kind == "rules":
            return f"rule {self.rule} of {self.check}"
        return f"code scanning job {self.workflow} ({', '.join(self.languages)})"

    @property
    def stretched(self) -> bool:
        return self.backlog_blocks_from > self.added + timedelta(days=BACKLOG_DAYS)


def target_text(t: tuple) -> str:
    if t[0] == "checks":
        return f"check {t[1]}"
    if t[0] == "rules":
        return f"rule {t[2]} of {t[1]}"
    return f"code scanning job {t[1]} ({t[2]})"


@dataclass
class AgentAdded:
    entries: list = field(default_factory=list)
    # SEC9-3: [(Entry, reason)] of the scans entries unshared_scans does not hold (their alerts count
    # for EST-07 like any scan's), so EST-07, the nightly and the backlog report can say why.
    suspended: list = field(default_factory=list)

    def of(self, kind: str) -> list:
        return [e for e in self.entries if e.kind == kind]

    def check_date(self, check_id: str) -> date | None:
        """The backlog date of a check an agent added (None: not one)."""
        for e in self.of("checks"):
            if e.check == check_id:
                return e.backlog_blocks_from
        return None

    def rule_until(self, check_id: str, rule: str, today: date) -> date | None:
        """The date an agent-added rule's existing findings start to count, while it is still ahead."""
        for e in self.of("rules"):
            if e.check == check_id and e.rule == rule and today < e.backlog_blocks_from:
                return e.backlog_blocks_from
        return None

    def rule_windows(self, check_ids, today: date) -> dict:
        """{(check, rule): date} for every agent-added rule of these checks still in its window."""
        ids = {check_ids} if isinstance(check_ids, str) else set(check_ids)
        return {(e.check, e.rule): e.backlog_blocks_from for e in self.of("rules")
                if e.check in ids and today < e.backlog_blocks_from}

    def scan_until(self, analysis_key: str, category: str, today: date) -> date | None:
        """The date an agent-added code scanning job's open alerts start to count (EST-07), while still
        ahead. Matched on the alert's most recent instance: its analysis key starts with the workflow path
        and ':', its category ends with '/language:<id>' of a listed language."""
        key, cat = str(analysis_key or ""), str(category or "")
        for e in self.of("scans"):
            if not key.startswith(e.workflow + ":"):
                continue
            if any(cat.endswith(f"/language:{lang}") for lang in e.languages) and today < e.backlog_blocks_from:
                return e.backlog_blocks_from
        return None


def unshared_scans(aa: AgentAdded, repo_root) -> AgentAdded:
    """The registry with each scans entry cut to the languages no other workflow of the checkout scans
    (SEC7-2, at run time): EST-07 holds only categories registered for a language no other scan covers,
    whatever a later reviewed change did to the workflows. Workflows that cannot be read: no scan is held.
    A registered workflow with a code scanning job of another shape than the guard allows (SEC9-4: one
    init step, languages exactly ${{ matrix.language }}, a matrix with the single key language, no
    category) holds nothing either. Each entry (or language) not held is in `suspended` with the reason
    (SEC9-3)."""
    others = [e for e in aa.entries if e.kind != "scans"]
    scans = aa.of("scans")

    def none_held(reason: str) -> AgentAdded:
        return AgentAdded(entries=others, suspended=[(e, reason) for e in scans])

    d = Path(repo_root) / ".github" / "workflows" if repo_root is not None else None
    if d is None or not d.is_dir():
        return none_held("the checkout has no .github/workflows folder")
    bad = _unreadable_workflows(d)
    if bad:
        return none_held(f".github/workflows/{bad} does not read as a workflow (it may hold any scan)")
    scanned = base_scans([repo_root])
    unnamed = sorted({w for w, x in scanned if x == UNRESOLVED})
    if unnamed:
        # SEC8-1: a scan whose languages nobody can name (empty, detected, an expression) may cover any
        # language, its own workflow's included: hold nothing.
        return none_held(f"{unnamed[0]} has a code scanning job whose languages are not named (empty, left to "
                         "CodeQL to detect, or an expression), so it may scan any language")
    out, suspended, shape = list(others), [], {}
    for e in scans:
        if e.workflow not in shape:
            shape[e.workflow] = _workflow_shape_problem(repo_root, e.workflow)
        if shape[e.workflow]:
            suspended.append((e, shape[e.workflow]))
            continue
        # SEC8-2: compared per extractor; the same workflow counts too when it scans the language under
        # another alias (a second alias job would otherwise get a fresh window for the same alerts).
        keep = []
        for lang in e.languages:
            also = sorted(f"{w} ({x})" for w, x in scanned
                          if canon(x) == canon(lang) and (w != e.workflow or x != lang))
            if also:
                suspended.append((Entry(kind="scans", added=e.added, backlog_blocks_from=e.backlog_blocks_from,
                                        workflow=e.workflow, languages=(lang,), issue=e.issue, owner=e.owner),
                                  f"{also[0]} scans the same language"))
            else:
                keep.append(lang)
        if keep:
            out.append(Entry(kind="scans", added=e.added, backlog_blocks_from=e.backlog_blocks_from,
                             workflow=e.workflow, languages=tuple(keep), issue=e.issue, owner=e.owner))
    return AgentAdded(entries=out, suspended=suspended)


def _workflow_shape_problem(repo_root, rel: str) -> str:
    """SEC9-4: the first job-shape problem of a registered workflow ('' when every code scanning job in it
    has the shape the guard allows). A workflow that is not in the checkout holds nothing."""
    text = _read(repo_root, rel)
    if text is None:
        return f"{rel} is not in the checkout"
    for jid, (job, inits, matrix) in _scan_jobs(text).items():
        probs = _shape_problems(f"{rel} job {jid}", job, inits, matrix)
        if probs:
            return probs[0]
    return ""


def _unreadable_workflows(d: Path) -> str:
    """The name of a workflow file of the folder that does not read as a YAML mapping (it may hold any
    scan), or ''."""
    for f in sorted(d.iterdir()):
        if f.is_file() and f.suffix in (".yml", ".yaml"):
            try:
                doc = _strict(f.read_text())
            except (OSError, UnicodeDecodeError, yaml.YAMLError):
                return f.name
            if not isinstance(doc, dict):
                return f.name
    return ""


def _date(v, what: str) -> date:
    return P.to_date(v, what)


def parse(doc, known_checks: set | None = None, where: str = FILE_NAME, need_owner: bool = True,
          today: date | None = None) -> AgentAdded:
    """The registry from its YAML document. Refuses (PolicyError, a configuration error like a bad
    rollout.yml): unknown keys, a missing key, a duplicate target, a value that is not a date, a check id
    checks.yml does not know (when known_checks is given), a stretched entry without an owner. Any date is
    allowed (owner decision d): only an agent is held to added + 56 days. today: refuse an `added` later
    than tomorrow (FIX7-4: `added` is the day the entry was first added; moving it forward would hide a
    stretched date)."""
    if doc is None:
        return AgentAdded()
    if not isinstance(doc, dict):
        raise P.PolicyError(f"{where}: top level must be a mapping")
    extra = set(doc) - {"version", *SECTIONS}
    if extra:
        raise P.PolicyError(f"{where}: unknown key(s) {', '.join(sorted(map(str, extra)))}")
    out, seen = AgentAdded(), set()
    for kind in SECTIONS:
        items = doc.get(kind) or []
        if not isinstance(items, list):
            raise P.PolicyError(f"{where}: {kind} must be a list")
        for n, raw in enumerate(items, 1):
            at = f"{where} {kind}[{n}]"
            if not isinstance(raw, dict):
                raise P.PolicyError(f"{at}: must be a mapping")
            bad = set(raw) - _KEYS[kind]
            if bad:
                raise P.PolicyError(f"{at}: unknown key(s) {', '.join(sorted(map(str, bad)))}")
            for k in _REQUIRED[kind] + ("added", "backlog_blocks_from"):
                if raw.get(k) in (None, "", []):
                    raise P.PolicyError(f"{at}: {k} is required")
            langs = raw.get("languages")
            if kind == "scans" and (not isinstance(langs, list) or not all(isinstance(x, str) and x for x in langs)):
                raise P.PolicyError(f"{at}: languages must be a list of language ids")
            issue = raw.get("issue")
            if issue is not None and (isinstance(issue, bool) or not isinstance(issue, int)):
                raise P.PolicyError(f"{at}: issue must be an issue number")
            e = Entry(kind=kind, added=_date(raw["added"], f"{at} added"),
                      backlog_blocks_from=_date(raw["backlog_blocks_from"], f"{at} backlog_blocks_from"),
                      check=str(raw.get("check") or ""), rule=str(raw.get("rule") or ""),
                      workflow=str(raw.get("workflow") or ""), languages=tuple(langs or ()) if kind == "scans" else (),
                      issue=issue, owner=str(raw.get("owner") or "").strip())
            if today is not None and e.added > today + timedelta(days=1):
                raise P.PolicyError(f"{at}: added {e.added} is in the future: added is the day the entry was first "
                                    "added and never changes (move backlog_blocks_from, with an owner:, to postpone)")
            if need_owner and e.stretched and not e.owner:
                raise P.PolicyError(f"{at}: backlog_blocks_from {e.backlog_blocks_from} is later than added + {BACKLOG_DAYS} "
                                    f"days ({e.added + timedelta(days=BACKLOG_DAYS)}): a stretched date needs an owner: "
                                    "(the person who decided it; every nightly lists it)")
            if known_checks is not None and e.check and e.check not in known_checks:
                raise P.PolicyError(f"{at}: no check has the id {e.check} (checks.yml)")
            for t in e.targets():
                if t in seen:
                    raise P.PolicyError(f"{at}: {target_text(t)} is listed twice")
                seen.add(t)
            out.entries.append(e)
    return out


def _known_checks(checks_path: Path | None) -> set | None:
    if checks_path is None or not Path(checks_path).is_file():
        return None
    doc = P.load_yaml(checks_path)
    return {str(c["id"]) for body in (doc.get("workflows") or {}).values()
            for c in ((body or {}).get("checks") or []) if isinstance(c, dict) and c.get("id")}


def load(path: Path, checks_path: Path | None = None, today: date | None = None) -> AgentAdded:
    """The registry file (a missing file is an empty registry). checks_path: checks.yml, to refuse an
    unknown check id. today: refuse an `added` in the future (default: today, UTC)."""
    path = Path(path)
    if not path.exists():
        return AgentAdded()
    try:
        doc = _strict(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise P.PolicyError(f"cannot read {path}: {exc}") from exc
    if today is None:
        from datetime import datetime, timezone
        today = datetime.now(timezone.utc).date()
    return parse(doc, _known_checks(checks_path), path.name, today=today)


def load_central(central_dir: Path | None = None) -> AgentAdded:
    """The harness's own registry (central config), never a product repo's settings folder."""
    from . import paths
    d = Path(central_dir) if central_dir is not None else paths.central_config()
    return load(d / FILE_NAME, d / "checks.yml")


def added_moved(base_text: str | None, head_text: str | None) -> list[str]:
    """FIX7-4: an entry's `added` never changes once it is merged, whoever edits it. It is the day the
    entry was first added, so "stretched" (backlog_blocks_from later than added + 56 days, owner:
    required, listed every nightly) always counts from that first day. To postpone a check a person
    moves backlog_blocks_from, never added. The pull request gate compares the registry with the base
    commit's (aggregate: a configuration error); HX-BOTPR refuses any change to an agent's entry."""
    base, _ = _entries(base_text)
    head, _ = _entries(head_text)
    was = {t: e.added for e in base for t in e.targets()}
    out = []
    for e in head:
        for t in e.targets():
            if t in was and was[t] != e.added:
                out.append(f"{FILE_NAME}: {target_text(t)}: added {e.added} differs from the base commit's {was[t]}: added "
                           "is the day the entry was first added and never changes (to postpone, move "
                           "backlog_blocks_from and name the owner:; every nightly lists it)")
                break
    return out


def split(findings, changed) -> tuple[list, list]:
    """(new, backlog) for a check an agent adds: a finding whose `file` the pull request changes is new;
    every other one is backlog. changed None (not a pull request run): all are backlog."""
    from .scanners import repo_path
    new, backlog = [], []
    ch = None if changed is None else {repo_path(c) for c in changed}
    for f in findings or []:
        path = repo_path((f or {}).get("file")) if isinstance(f, dict) else ""
        (new if ch is not None and path in ch else backlog).append(f)
    return new, backlog


# ---------------------------------------------------------------- the nightly's notes (owner additions e, f)


def nightly_notes(aa: AgentAdded, today: date, days: int = NOTICE_DAYS, counts: dict | None = None) -> list[str]:
    """Plain lines for the nightly: every entry whose backlog date is within `days` (advance warning), and
    every stretched entry (date later than added + 56 days) with its date and owner. counts: {target: n}
    when the caller knows how many backlog findings would start to block."""
    out = []
    for e in aa.entries:
        left = (e.backlog_blocks_from - today).days
        if 0 < left <= days:
            n = None
            if counts:
                vals = [counts[t] for t in e.targets() if t in counts]
                n = sum(vals) if vals else None
            where = ("EST-07 lists how many" if e.kind == "scans" else "the gate's Blocks soon list on a default-branch run counts them")
            what = (f"its {n} existing finding{'s' if n != 1 else ''}" if n is not None
                    else f"its existing findings ({where})")
            out.append(f"agent-added {e.name}: in {left} day{'s' if left != 1 else ''} ({e.backlog_blocks_from}) "
                       f"{what} start to block")
    for e in aa.entries:
        if e.stretched:
            past = " (date passed)" if e.backlog_blocks_from <= today else ""
            out.append(f"agent-added {e.name}: backlog date stretched to {e.backlog_blocks_from}{past} "
                       f"(added {e.added}; an agent's date would be {e.added + timedelta(days=BACKLOG_DAYS)}) by {e.owner}")
    out += suspended_notes(aa)
    return out


def suspended_notes(aa: AgentAdded) -> list[str]:
    """SEC9-3: one line per scans entry (or language) unshared_scans does not hold, with the reason."""
    return [f"agent-added {e.name}: hold suspended ({reason}): its open alerts count for EST-07 now, like any "
            f"scan's, not from {e.backlog_blocks_from}" for e, reason in aa.suspended]


# ---------------------------------------------------------------- the guard rule (push guard, HX-BOTPR)


def _read(root, rel: str) -> str | None:
    if root is None:
        return None
    p = Path(root) / rel
    if not p.is_file():
        return None
    try:
        return p.read_bytes().decode("utf-8", errors="replace")
    except OSError:
        return None


def _strict(text):
    """The reader that refuses a key written twice (SEC11-1): agent-added.yml and checks.yml are
    agent-writable (new-gate)."""
    from .weaken import strict_load
    return strict_load(text)


def _y(text: str | None):
    if text is None:
        return None
    try:
        return _strict(text)
    except yaml.YAMLError:
        return None


def _check_ids(text: str | None) -> set:
    doc = _y(text)
    if not isinstance(doc, dict):
        return set()
    return {str(c["id"]) for body in (doc.get("workflows") or {}).values() if isinstance(body, dict)
            for c in (body.get("checks") or []) if isinstance(c, dict) and c.get("id")}


def _rule_ids(text: str | None) -> set:
    doc = _y(text)
    if not isinstance(doc, dict) or not isinstance(doc.get("rules"), list):
        return set()
    return {str(r["id"]) for r in doc["rules"] if isinstance(r, dict) and r.get("id")}


UNRESOLVED = "<unresolved>"

# CodeQL language ids that name one extractor (SEC8-2): compared in one form, so a job for one alias is
# not "a language no base workflow scans" next to a job for another.
_CANON = {"javascript": "javascript-typescript", "typescript": "javascript-typescript",
          "javascript-typescript": "javascript-typescript", "c": "c-cpp", "cpp": "c-cpp", "c-cpp": "c-cpp",
          "java": "java-kotlin", "kotlin": "java-kotlin", "java-kotlin": "java-kotlin",
          "csharp": "csharp", "c#": "csharp"}


def canon(lang: str) -> str:
    """One id per CodeQL extractor (javascript, typescript and javascript-typescript are one)."""
    s = str(lang).strip().lower()
    return _CANON.get(s, s)


def _trim(s: str) -> str:
    """Trimmed as the action (JavaScript's trim) trims: Unicode white space and the byte order mark."""
    return re.sub(r"^[\s\ufeff]+|[\s\ufeff]+$", "", s)


def _resolve(value, matrix: dict) -> list:
    """The language ids of a codeql init `languages:` value, with ${{ matrix.<key> }} resolved. A missing,
    empty or blank value (CodeQL then detects the languages itself), a value that is not plain text, or a
    matrix value that is empty gives UNRESOLVED (SEC8-1): a scan of a language nobody can name."""
    if value is None or isinstance(value, bool) or not isinstance(value, (str, int)):
        return [UNRESOLVED]
    s = _trim(str(value))
    m = re.fullmatch(r"\$\{\{\s*matrix\.([A-Za-z0-9_-]+)\s*\}\}", s)
    if m:
        vals = matrix.get(m.group(1)) if isinstance(matrix, dict) else None
        raw = list(vals) if isinstance(vals, list) else []
        for inc in (matrix.get("include") or []) if isinstance(matrix, dict) else []:
            if isinstance(inc, dict) and inc.get(m.group(1)) is not None:
                raw.append(inc[m.group(1)])
        out = [_trim(str(x)) if isinstance(x, (str, int)) and not isinstance(x, bool) and _trim(str(x))
               else UNRESOLVED for x in raw]
        return out or [UNRESOLVED]
    if "${{" in s:
        return [UNRESOLVED]
    out = [_trim(x) for x in s.split(",") if _trim(x)]
    return out or [UNRESOLVED]


def scans_of(text: str | None, rel: str) -> set:
    """{(workflow path, language)} of every github/codeql-action/init step in a workflow."""
    doc = _y(text)
    out = set()
    if not isinstance(doc, dict):
        return out
    for job in (doc.get("jobs") or {}).values() if isinstance(doc.get("jobs"), dict) else []:
        if not isinstance(job, dict):
            continue
        strat = job.get("strategy") if isinstance(job.get("strategy"), dict) else {}
        matrix = strat.get("matrix") if isinstance(strat.get("matrix"), dict) else {}
        for st in job.get("steps") or []:
            if isinstance(st, dict) and str(st.get("uses") or "").lower().startswith("github/codeql-action/init@"):
                w = st.get("with") if isinstance(st.get("with"), dict) else {}
                for lang in _resolve(w.get("languages"), matrix):
                    out.add((rel, lang))
    return out


def _entries(text: str | None) -> tuple[list, str]:
    """(entries, problem) of a registry text: unknown checks are not refused here (the gate does)."""
    if text is None:
        return [], ""
    try:
        return parse(_strict(text), need_owner=False).entries, ""   # the date rule below says what is wrong
    except (yaml.YAMLError, P.PolicyError) as exc:
        return [], str(exc)[:200]


def _last(rule_id: str) -> str:
    """The part of a Semgrep rule id a finding is reported (and windowed) under."""
    return str(rule_id).rsplit(".", 1)[-1]


def _checkov_ids(text: str | None) -> tuple[set, list]:
    """(ids, problems) of a custom Checkov check, read from the Python syntax (SEC7-1): a string `id=`
    keyword of a call, or a string assigned to `id` / `self.id`. A comment or a docstring never counts.
    A file that does not parse, or an `id=` that is neither a string nor a name, is a problem."""
    import ast
    if text is None:
        return set(), []
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError) as exc:
        return set(), [f"does not parse as Python ({type(exc).__name__})"]
    ids, problems = set(), []

    def lit(v):
        return v.value if isinstance(v, ast.Constant) and isinstance(v.value, str) else None

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            for kw in node.keywords:
                if kw.arg == "id":
                    v = lit(kw.value)
                    if v is not None:
                        ids.add(v)
                    elif not isinstance(kw.value, ast.Name):
                        problems.append("a check id that is not a plain string")
        elif isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            v = lit(node.value) if node.value is not None else None
            for t in targets:
                if v is not None and ((isinstance(t, ast.Name) and t.id == "id") or
                                      (isinstance(t, ast.Attribute) and t.attr == "id")):
                    ids.add(v)
    return ids, problems


def _is_custom_check(p: str) -> bool:
    return p.startswith(CHECKOV_CUSTOM) and p.endswith(".py")


def _rule_candidate(rel: str) -> bool:
    from . import weaken
    p = agentpaths_norm(rel)
    return bool(p) and (weaken._is_rule_file(rel) or _is_custom_check(p) or p == LOCKED_RULES_REL)   # noqa: SLF001


def agentpaths_norm(rel: str) -> str:
    from . import agentpaths
    return agentpaths.norm(str(rel)) or ""


_SKIP_DIRS = {".git", "node_modules", "bin", "obj", "__pycache__", ".venv", "venv"}


def _walk(root) -> list:
    import os
    if root is None or not Path(root).is_dir():
        return []
    out = []
    for d, dirs, files in os.walk(root):
        dirs[:] = [x for x in dirs if x not in _SKIP_DIRS]
        for f in files:
            out.append(Path(os.path.relpath(os.path.join(d, f), root)).as_posix())
    return out


def base_rule_ids(changed, base_root, head_root, tree_root=None) -> dict:
    """Every rule id the scanners could load at the base (SEC7-1): {"semgrep": {last part}, "checkov":
    {id}, "locked": {last part}}. A file the change does not touch is read from the full tree (tree_root,
    else head_root: an untouched file is the same at both); a changed file from base_root (missing there:
    new). Read as widely as possible (every Semgrep-style rule file, every custom check at any depth, the
    text form of an id too): an id counts as added only when it is nowhere in the base."""
    changed_n = {agentpaths_norm(c) for c in changed}
    texts: dict = {}
    for rel in _walk(tree_root if tree_root is not None else head_root):
        if _rule_candidate(rel) and agentpaths_norm(rel) not in changed_n:
            texts[rel] = _read(tree_root if tree_root is not None else head_root, rel)
    for rel in {str(c) for c in changed}:
        if _rule_candidate(rel):
            t = _read(base_root, rel)
            if t is not None:
                texts[rel] = t
    out = {"semgrep": set(), "checkov": set(), "locked": set()}
    for rel, t in texts.items():
        if t is None:
            continue
        p = agentpaths_norm(rel)
        if p == LOCKED_RULES_REL:
            out["locked"] |= {_last(x) for x in _strings(_y(t))}
        elif _is_custom_check(p):
            out["checkov"] |= _checkov_ids(t)[0] | set(_ANY_ID_TEXT.findall(t))
        else:
            out["semgrep"] |= {_last(r) for r in _rule_ids(t)} | {_last(x) for x in _ANY_ID_TEXT.findall(t)}
    if not out["locked"]:
        # The harness's own list as shipped with this code (the same file in the harness repo).
        try:
            from . import paths
            out["locked"] |= {_last(x) for x in _strings(_y((paths.central_config() / "locked-rules.yml").read_text()))}
        except OSError:
            pass
    return out


def _strings(doc) -> list:
    if isinstance(doc, str):
        return [doc]
    if isinstance(doc, dict):
        return [s for v in doc.values() for s in _strings(v)]
    if isinstance(doc, list):
        return [s for v in doc for s in _strings(v)]
    return []


def _scan_jobs(text: str | None) -> dict:
    """{job id: (job dict, [init `with` dicts], matrix dict)} of the jobs with a codeql init step."""
    doc = _y(text)
    out = {}
    if not isinstance(doc, dict) or not isinstance(doc.get("jobs"), dict):
        return out
    for jid, job in doc["jobs"].items():
        if not isinstance(job, dict):
            continue
        strat = job.get("strategy") if isinstance(job.get("strategy"), dict) else {}
        matrix = strat.get("matrix") if isinstance(strat.get("matrix"), dict) else {}
        inits = [st.get("with") if isinstance(st.get("with"), dict) else {} for st in job.get("steps") or []
                 if isinstance(st, dict) and str(st.get("uses") or "").lower().startswith("github/codeql-action/init@")]
        if inits:
            out[str(jid)] = (job, inits, matrix)
    return out


_MATRIX_LANG = re.compile(r"^\$\{\{\s*matrix\.language\s*\}\}$")


def _shape_problems(where: str, job: dict, inits: list, matrix: dict) -> list:
    """The job shape that makes an alert's category the language analysed (SEC7-2; at run time SEC9-4)."""
    if len(inits) != 1:
        return [f"{where}: a code scanning job that adds a scan has one codeql init step"]
    out = []
    if not _MATRIX_LANG.match(str(inits[0].get("languages") or "").strip()):
        out.append(f"{where}: init languages must be exactly ${{{{ matrix.language }}}} (the alert category comes "
                   "from the matrix, so the matrix must say what the job analyses)")
    vals = matrix.get("language")
    if set(matrix) != {"language"} or not isinstance(vals, list) or not vals or \
            not all(isinstance(v, str) and re.fullmatch(r"[a-z0-9-]+", v) for v in vals):
        out.append(f"{where}: the matrix must have the single key language, a list of language ids")
    for st in job.get("steps") or []:
        w = st.get("with") if isinstance(st, dict) and isinstance(st.get("with"), dict) else {}
        if isinstance(st, dict) and str(st.get("uses") or "").lower().startswith("github/codeql-action/") and "category" in w:
            out.append(f"{where}: a category input decouples the alert category from the language analysed")
    return out


def scan_job_problems(rel: str, base_text: str | None, head_text: str | None, base_scanned: set) -> list:
    """Why an added or changed code scanning job could put another scan's alerts under a hold (SEC7-2).
    EST-07 holds an alert by its category, which GitHub builds from the job's matrix (`/language:<value>`),
    while the job analyses what its init step's `languages` says. So a job that adds a scan must (a) have
    one init step whose `languages` is exactly ${{ matrix.language }}, with a matrix whose only key is
    `language`, a list of plain ids (the category is then the language analysed), and (b) scan only
    languages no base workflow scans (base_scanned: every (workflow, language) of the base), so no alert
    of an existing scan can carry the new entry's category."""
    out = []
    base_jobs, head_jobs = _scan_jobs(base_text), _scan_jobs(head_text)
    scanned_langs = {lang for _w, lang in base_scanned}
    for jid, (job, inits, matrix) in head_jobs.items():
        new_scans = scans_of(_job_doc(jid, job), rel) - scans_of(_job_doc(jid, base_jobs[jid][0]) if jid in base_jobs else None, rel)
        if not new_scans:
            continue
        where = f"{rel} job {jid}"
        out += _shape_problems(where, job, inits, matrix)
        if len(inits) != 1:
            continue
        langs = {lang for _w, lang in new_scans}
        if jid not in base_jobs:
            langs |= {lang for _w, lang in scans_of(_job_doc(jid, job), rel)}
        scanned_canon = {canon(x) for x in scanned_langs}
        again = sorted(lang for lang in langs if canon(lang) in scanned_canon)
        if again:
            out.append(f"{where}: scans {', '.join(again)}, which a base workflow already scans (its alerts would "
                       "fall under this job's hold)")
    return out


def _job_doc(jid, job) -> str | None:
    if job is None:
        return None
    import yaml as _yaml
    return _yaml.safe_dump({"jobs": {jid: job}})


def base_scans(roots) -> set:
    """{(workflow, language)} of every codeql init step in the base workflows (the first root holding a
    .github/workflows folder)."""
    for r in roots:
        d = Path(r) / ".github" / "workflows" if r is not None else None
        if d is not None and d.is_dir():
            out = set()
            for f in sorted(d.iterdir()):
                if f.is_file() and f.suffix in (".yml", ".yaml"):
                    rel = f".github/workflows/{f.name}"
                    out |= scans_of(_read(r, rel), rel)
            return out
    return set()


def added_targets(changed, base_root, head_root, base_ids: dict | None = None, problems: list | None = None) -> list[tuple]:
    """What the change adds, as registry targets: check ids (checks.yml), Semgrep rule ids (rule files),
    Checkov custom check ids (PR-07 custom checks) and code scanning jobs (workflow, language).
    base_ids (base_rule_ids): a rule id counts as added only when it is nowhere in the base (SEC7-1); a
    collision, a repeat across files, an id of the wrong shape is put in problems and never added."""
    from . import agentpaths, scanners, weaken
    out: list[tuple] = []
    probs = problems if problems is not None else []
    ids = base_ids or {"semgrep": set(), "checkov": set(), "locked": set()}
    seen_semgrep: dict = {}
    seen_checkov: dict = {}
    for rel in sorted({str(c) for c in changed}):
        p = agentpaths_norm(rel)
        base_t, head_t = _read(base_root, rel), _read(head_root, rel)
        if head_t is None:
            continue
        if p == "harness/config/checks.yml":
            out += [("checks", c) for c in sorted(_check_ids(head_t) - _check_ids(base_t))]
        elif weaken._is_rule_file(rel):   # noqa: SLF001 - same package
            for r in sorted(_rule_ids(head_t) - _rule_ids(base_t)):
                if r in seen_semgrep:
                    probs.append(f"{rel}: rule id {r} is also added in {seen_semgrep[r]}")
                    continue
                seen_semgrep[r] = rel
                if _last(r) in ids["semgrep"] | ids["locked"]:
                    probs.append(f"{rel}: rule id {r} already exists (a rule file, or a community or locked rule "
                                 "the scanners load): a new rule needs a new id")
                elif not AGENT_SEMGREP_ID.match(r):
                    probs.append(f"{rel}: a new Semgrep rule id must be harness-<name> (lower case, no dot); {r} is not")
                else:
                    out.append(("rules", scanners.semgrep_check(r), r))
        elif _is_custom_check(p):
            head_ids, bad = _checkov_ids(head_t)
            probs += [f"{rel}: {b}" for b in bad]
            new = head_ids - _checkov_ids(base_t)[0]
            for r in sorted(new):
                if r in seen_checkov:
                    probs.append(f"{rel}: check id {r} is also added in {seen_checkov[r]}")
                    continue
                seen_checkov[r] = rel
                if r in ids["checkov"]:
                    probs.append(f"{rel}: check id {r} already exists in a custom check: a new check needs a new id")
                elif not AGENT_CHECKOV_ID.match(r):
                    probs.append(f"{rel}: a new custom check id must be HX_<NAME>; {r} is not")
                elif p.count("/") != CHECKOV_CUSTOM.count("/"):
                    probs.append(f"{rel}: a new custom check sits in the custom-checks folder itself, where the canary "
                                 "reads the ids (scanners.custom_check_ids)")
                else:
                    out.append(("rules", "PR-07", r))
        elif agentpaths.is_workflow(rel):
            out += [("scans", w, lang) for w, lang in sorted(scans_of(head_t, rel) - scans_of(base_t, rel))]
    return out


def change_problems(changed, base_root, head_root, today: date, created: date | None = None,
                    tree_root=None, ref_root=None) -> list[tuple]:
    """[(reason, detail)] for an agent change in the harness repo (botpr._core): every check, rule or code
    scanning job it adds needs its own new agent-added.yml entry with added the day of the change and
    backlog_blocks_from exactly added + 56 days; a new entry must name something this change adds (else it
    would give an existing check a warn window); an addition to a rule list with no window support
    (licences.yml) is a person's change. A changed or removed entry is weaken.py's window_changed.
    today: the run's date (UTC). created: the pull request's creation date (HX-BOTPR); the guard has none.
    The registry is compared base to head only when the change touches it; otherwise its one version (the
    head checkout, else tree_root: the guard's checkout, which on a later attempt holds the task's own
    earlier entries) is both, since HX-BOTPR's base tree holds the changed files only."""
    from . import agentpaths, weaken
    fails: list[tuple] = []
    reg_rel = next((str(c) for c in changed if (agentpaths.norm(str(c)) or "") == FILE_REL), None)
    if reg_rel is not None:
        head_text, base_text = _read(head_root, reg_rel), _read(base_root, reg_rel)
    else:
        head_text = _read(head_root, FILE_REL)
        if head_text is None:
            head_text = _read(tree_root, FILE_REL)
        base_text = head_text
    head_entries, problem = _entries(head_text)
    if problem:
        fails.append(("outside_category", f"{FILE_REL}: cannot be read: {problem}"))
    base_entries, _ = _entries(base_text)
    base_targets = {t for e in base_entries for t in e.targets()}
    head_by_target = {t: e for e in head_entries for t in e.targets()}
    id_problems: list = []
    bids = base_rule_ids(changed, base_root, head_root, tree_root)
    locked = bids["locked"]
    adds = added_targets(changed, base_root, head_root, bids, id_problems)
    for d in id_problems:
        fails.append(("check_weakened", str(weaken.Weakening("window_added", d.split(":", 1)[0], d))))
    scanned = base_scans([ref_root, tree_root, base_root])
    for rel in sorted({str(c) for c in changed}):
        if agentpaths.is_workflow(rel):
            for d in scan_job_problems(rel, _read(base_root, rel), _read(head_root, rel), scanned):
                fails.append(("check_weakened", str(weaken.Weakening("window_added", rel, d))))
    # SEC9-2: two ids of one extractor added in one change (one matrix, two jobs or two workflows) would each
    # get an entry the run-time rule then cuts (the same code scanned twice): scan it under one id.
    by_extractor: dict = {}
    for t in adds:
        if t[0] == "scans" and t[2] != UNRESOLVED:
            by_extractor.setdefault(canon(t[2]), []).append(t)
    for c, ts in sorted(by_extractor.items()):
        if len(ts) > 1:
            fails.append(("check_weakened", str(weaken.Weakening(
                "window_added", ts[0][1], f"{', '.join(target_text(t) for t in ts)}: one CodeQL extractor ({c}) added "
                                          "under more than one id in one change; scan it once, under one id"))))
    for t in adds:
        if t not in head_by_target:
            fails.append(("outside_category", f"{target_text(t)} is added without an entry in {FILE_REL} "
                                              f"(added: <today>, backlog_blocks_from: added + {BACKLOG_DAYS} days)"))
    first = (created or today) - timedelta(days=1)
    last = today + timedelta(days=1)
    for t, e in head_by_target.items():
        if t in base_targets:
            continue
        if t not in adds:
            fails.append(("check_weakened", str(weaken.Weakening(
                "window_added", FILE_REL, f"{target_text(t)}: not added by this change (a warn window for an existing check)"))))
            continue
        if t[0] == "rules" and _last(t[2]) in locked:
            fails.append(("check_weakened", str(weaken.Weakening(
                "window_added", FILE_REL, f"{target_text(t)}: a locked rule never gets a warn window"))))
            continue
        if not first <= e.added <= last:
            fails.append(("outside_category", f"{FILE_REL}: {target_text(t)}: added {e.added} is not the day of this "
                                              f"change ({first} to {last})"))
        elif e.backlog_blocks_from != e.added + timedelta(days=BACKLOG_DAYS):
            fails.append(("outside_category", f"{FILE_REL}: {target_text(t)}: backlog_blocks_from {e.backlog_blocks_from} "
                                              f"must be exactly added + {BACKLOG_DAYS} days "
                                              f"({e.added + timedelta(days=BACKLOG_DAYS)}); only a person may set another date"))
    for rel in sorted({str(c) for c in changed}):
        if _basename(rel) in ("licences.yml", "licenses.yml") and weaken._added_lines(   # noqa: SLF001
                _read(base_root, rel), _read(head_root, rel)):
            fails.append(("outside_category", f"{rel}: an addition to a licence list has no warn window; a person's change"))
    return list(dict.fromkeys(fails))


def _basename(rel: str) -> str:
    return str(rel).rsplit("/", 1)[-1].lower()


def registry_entries_json(text: str | None) -> list[str]:
    """Each raw entry of a registry text as canonical JSON (weaken.window_changed compares them)."""
    doc = _strict(text) if text else None
    out = []
    if isinstance(doc, dict):
        for kind in SECTIONS:
            for raw in doc.get(kind) or []:
                out.append(json.dumps([kind, raw], sort_keys=True, default=str))
    return out
