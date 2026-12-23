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
CHECKOV_CUSTOM = "harness/github/pr-gate/pr-07-checkov/custom-checks/"
_CHECKOV_ID = re.compile(r'\bid\s*=\s*"(HX_[A-Z0-9_]+)"')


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


def _date(v, what: str) -> date:
    return P.to_date(v, what)


def parse(doc, known_checks: set | None = None, where: str = FILE_NAME, need_owner: bool = True) -> AgentAdded:
    """The registry from its YAML document. Refuses (PolicyError, a configuration error like a bad
    rollout.yml): unknown keys, a missing key, a duplicate target, a value that is not a date, a check id
    checks.yml does not know (when known_checks is given), a stretched entry without an owner. Any date is
    allowed (owner decision d): only an agent is held to added + 56 days."""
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


def load(path: Path, checks_path: Path | None = None) -> AgentAdded:
    """The registry file (a missing file is an empty registry). checks_path: checks.yml, to refuse an
    unknown check id."""
    path = Path(path)
    if not path.exists():
        return AgentAdded()
    try:
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise P.PolicyError(f"cannot read {path}: {exc}") from exc
    return parse(doc, _known_checks(checks_path), path.name)


def load_central(central_dir: Path | None = None) -> AgentAdded:
    """The harness's own registry (central config), never a product repo's settings folder."""
    from . import paths
    d = Path(central_dir) if central_dir is not None else paths.central_config()
    return load(d / FILE_NAME, d / "checks.yml")


def split(findings, changed) -> tuple[list, list]:
    """(new, backlog) for a check an agent adds: a finding whose `file` the pull request changes is new;
    every other one is backlog. changed None (not a pull request run): all are backlog."""
    new, backlog = [], []
    ch = None if changed is None else {str(c).lstrip("./") for c in changed}
    for f in findings or []:
        path = str((f or {}).get("file") or "").lstrip("./") if isinstance(f, dict) else ""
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
    return out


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


def _y(text: str | None):
    if text is None:
        return None
    try:
        return yaml.safe_load(text)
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


def _resolve(value, matrix: dict) -> list:
    """The language ids of a codeql init `languages:` value, with ${{ matrix.<key> }} resolved."""
    s = str(value or "").strip()
    m = re.fullmatch(r"\$\{\{\s*matrix\.([A-Za-z0-9_-]+)\s*\}\}", s)
    if m:
        vals = matrix.get(m.group(1)) if isinstance(matrix, dict) else None
        out = [str(x) for x in vals] if isinstance(vals, list) else []
        for inc in (matrix.get("include") or []) if isinstance(matrix, dict) else []:
            if isinstance(inc, dict) and inc.get(m.group(1)) is not None:
                out.append(str(inc[m.group(1)]))
        return out or ["<unresolved>"]
    if "${{" in s:
        return ["<unresolved>"]
    return [x.strip() for x in s.split(",") if x.strip()]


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
        return parse(yaml.safe_load(text), need_owner=False).entries, ""   # the date rule below says what is wrong
    except (yaml.YAMLError, P.PolicyError) as exc:
        return [], str(exc)[:200]


def added_targets(changed, base_root, head_root) -> list[tuple]:
    """What the change adds, as registry targets: check ids (checks.yml), Semgrep rule ids (rule files),
    Checkov custom check ids (PR-07 custom checks) and code scanning jobs (workflow, language)."""
    from . import agentpaths, scanners, weaken
    out: list[tuple] = []
    for rel in sorted({str(c) for c in changed}):
        p = agentpaths.norm(rel) or ""
        base_t, head_t = _read(base_root, rel), _read(head_root, rel)
        if head_t is None:
            continue
        if p == "harness/config/checks.yml":
            out += [("checks", c) for c in sorted(_check_ids(head_t) - _check_ids(base_t))]
        elif weaken._is_rule_file(rel):   # noqa: SLF001 - same package
            out += [("rules", scanners.semgrep_check(r), r) for r in sorted(_rule_ids(head_t) - _rule_ids(base_t))]
        elif p.startswith(CHECKOV_CUSTOM) and p.endswith(".py"):
            new = set(_CHECKOV_ID.findall(head_t)) - set(_CHECKOV_ID.findall(base_t or ""))
            out += [("rules", "PR-07", r) for r in sorted(new)]
        elif agentpaths.is_workflow(rel):
            out += [("scans", w, lang) for w, lang in sorted(scans_of(head_t, rel) - scans_of(base_t, rel))]
    return out


def change_problems(changed, base_root, head_root, today: date, created: date | None = None,
                    tree_root=None) -> list[tuple]:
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
    adds = added_targets(changed, base_root, head_root)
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
    doc = yaml.safe_load(text) if text else None
    out = []
    if isinstance(doc, dict):
        for kind in SECTIONS:
            for raw in doc.get(kind) or []:
                out.append(json.dumps([kind, raw], sort_keys=True, default=str))
    return out
