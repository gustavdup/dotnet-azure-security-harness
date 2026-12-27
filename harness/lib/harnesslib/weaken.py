"""The weakening detector (plan 4.2 check_weakened): compares the base and head trees of a
pull request and lists every change that makes a check weaker. Each rule has a passing twin test
(harness/tests/test_400_g1_weaken.py).

detect(base_root, head_root, changed) reads only the changed paths, in both trees (a path missing
from a tree was added or deleted there). Files are read as structure (YAML, JSON, Python's ast), never
by a regular expression over a whole settings file. A changed settings file that cannot be parsed is
itself a weakening (`unreadable`): nothing can be proven about it.

Rule ids (RULES) are fixed: the HX-BOTPR detail and the audit rows name them.
"""
from __future__ import annotations

import ast
import json
import re
import tomllib
from collections import Counter
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

import yaml

from . import agentpaths


@dataclass
class Weakening:
    rule: str        # a fixed rule id, one of RULES
    file: str
    detail: str = ""

    def __str__(self) -> str:
        return f"{self.rule}: {self.file}" + (f" ({self.detail})" if self.detail else "")


RULES = (
    "unreadable",
    "registry_check_removed", "registry_check_optional",
    "lock_set_smaller",
    "rollout_loosened",
    "suppression_added", "baseline_added", "allowlist_added", "quarantine_added", "dismissal_added",
    "inline_suppression_added",
    "plant_removed", "plant_expectation_changed", "known_issue_added",
    "test_deleted", "tests_fewer", "skip_added",
    "workflow_continue_on_error", "workflow_if_added", "workflow_permissions_wider", "workflow_job_removed",
    "workflow_step_removed", "workflow_trigger_narrowed",
    "dependabot_entry_removed", "dependabot_ignore_added", "updates_turned_off",
    "scope_narrowed", "name_redefined",
    # 4.0.0 beta.4 (D14): agent-added.yml, the warn windows of what an agent adds
    "window_added", "window_changed",
    # 4.0.0 beta.5 (FR12-1): what changes which tests the compiler or the runner sees, without a skip word
    "test_alias_added", "conditional_added", "test_attribute_changed", "test_build_changed",
    # 4.0.0 beta.5 (B5D, INT-SETTINGS): the repo's ruleset floor in baseline.toml, and CODEOWNERS
    "ruleset_floor_lowered", "codeowners_weaker",
    # 4.0.0-beta.7 (the beta group, PR C): a core check moved to beta, its warn window added or made later (a
    # date added to an existing check, a date moved later, `added` moved later), and its gate mode changed
    "stage_lowered", "warn_until_extended", "full_to_light", "light_removed",
)
# Notices, never weakenings (detect never returns them; notices() does): a beta check never blocks, so
# removing one takes nothing away from a verdict (4.0.0-beta.7).
NOTICE_RULES = ("beta_removed",)

# ---------------------------------------------------------------- reading


class _Unreadable(Exception):
    pass


def _text(root: Path, rel: str) -> str | None:
    p = Path(root) / rel
    if not p.is_file():
        return None
    try:
        return p.read_bytes().decode("utf-8", errors="replace")
    except OSError as exc:
        raise _Unreadable(f"{type(exc).__name__}") from None


class _NoDuplicateKeys(yaml.SafeLoader):
    """A YAML loader that refuses a key written twice in one mapping. PyYAML keeps the last one, so a
    second `skip_allowlist:` (or any key) at the end of a file would silently replace the first."""


def _no_duplicates(loader, node, deep=False):
    if not isinstance(node, yaml.MappingNode):
        # `!!map xy` (a tag on a scalar or a list): construct_mapping raises the YAML error (review of #320 M1).
        return loader.construct_mapping(node, deep=deep)
    seen = set()
    merges = 0
    for key_node, _ in node.value:
        if key_node.tag == "tag:yaml.org,2002:merge":
            # `<<: *anchor`: merged keys may be overridden, that is what merge is for. A second `<<:`
            # in one mapping is a key written twice like any other (`<<: [*a, *b]` merges several).
            merges += 1
            if merges > 1:
                raise yaml.constructor.ConstructorError(None, None, "the key '<<' is written twice", key_node.start_mark)
            continue
        key = loader.construct_object(key_node, deep=deep)
        try:
            dup = key in seen
            seen.add(key)
        except TypeError:
            continue
        if dup:
            raise yaml.constructor.ConstructorError(None, None, f"the key {key!r} is written twice", key_node.start_mark)
    return loader.construct_mapping(node, deep=deep)


_NoDuplicateKeys.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _no_duplicates)


class NotYaml(yaml.YAMLError):
    """Text the reader fails on with a Python error, not a YAML error: an integer over Python's digit
    limit, nesting deeper than the recursion limit, a value that cannot be built (review of #320 M1).
    A yaml.YAMLError, so every caller that refuses unreadable YAML refuses this too (fail closed)."""

    def __init__(self, exc: BaseException):
        super().__init__(f"{type(exc).__name__}")
        self.problem = type(exc).__name__


def strict_load(text: str):
    """yaml.safe_load with a key written twice refused (ConstructorError, a yaml.YAMLError): for every
    config file an agent pull request may touch (SEC10-4, SEC11-1), so the last copy of a repeated key
    never silently wins at runtime. Any other failure to read is a yaml.YAMLError too (NotYaml)."""
    try:
        return yaml.load(text, Loader=_NoDuplicateKeys)  # noqa: S506 - a SafeLoader subclass
    except yaml.YAMLError:
        raise
    except (ValueError, TypeError, RecursionError, OverflowError) as exc:
        raise NotYaml(exc) from None


def strict_load_all(text: str) -> list:
    """Every document of the text, read as strict_load reads one."""
    try:
        return list(yaml.load_all(text, Loader=_NoDuplicateKeys))  # noqa: S506 - a SafeLoader subclass
    except yaml.YAMLError:
        raise
    except (ValueError, TypeError, RecursionError, OverflowError) as exc:
        raise NotYaml(exc) from None


def _yaml(text: str | None):
    if text is None:
        return None
    try:
        return strict_load(text)
    except yaml.constructor.ConstructorError as exc:
        if "written twice" in str(exc.problem or ""):
            raise _Unreadable(f"not valid YAML: {exc.problem}") from None
        raise _Unreadable(f"not valid YAML ({type(exc).__name__})") from None
    except yaml.YAMLError as exc:
        raise _Unreadable(f"not valid YAML ({type(exc).__name__})") from None


def _name(rel: str) -> str:
    return PurePosixPath(rel).name.lower()


def _content_lines(text: str | None) -> Counter:
    """Non-blank, non-comment lines (stripped), counted."""
    out: Counter = Counter()
    for line in (text or "").splitlines():
        s = line.strip()
        if s and not s.startswith(("#", "//")):
            out[s] += 1
    return out


def _added_lines(base: str | None, head: str | None) -> list:
    return list((_content_lines(head) - _content_lines(base)).elements())


def _removed_lines(base: str | None, head: str | None) -> list:
    return list((_content_lines(base) - _content_lines(head)).elements())


# ---------------------------------------------------------------- exception files (line rules)

# basename -> rule: a content line added to one of these files lets something through.
EXCEPTION_FILES = {
    "suppressions.yml": "suppression_added",
    ".gitleaksignore": "suppression_added",
    ".semgrepignore": "suppression_added",
    ".trivyignore": "suppression_added",
    "accepted-access.yml": "allowlist_added",
    "advisory-decisions.yml": "suppression_added",
    "flaky-tests.yml": "quarantine_added",
    "self-improve-ignores.yml": "dismissal_added",
    "baseline.toml": "baseline_added",
}


def _exception_file_rule(rel: str) -> str:
    n = _name(rel)
    p = agentpaths.norm(rel) or rel.lower()
    if n in EXCEPTION_FILES:
        return EXCEPTION_FILES[n]
    if n.endswith(".baseline.json") or "/baselines/" in f"/{p}":
        return "baseline_added"
    return ""


def _rule_exception_file(rel, base, head, out):
    rule = _exception_file_rule(rel)
    if not rule or head is None:
        return
    added = _added_lines(base, head)
    if added:
        out.append(Weakening(rule, rel, f"{len(added)} line(s) added"))


def _rule_guard(rel, base, head, out):
    """guard.yml: an allowlist grows, or the key file extensions shrink, or the file goes (the harness
    default applies then, which the base did not choose)."""
    if _name(rel) != "guard.yml" or head is None:
        if _name(rel) == "guard.yml" and base is not None:
            out.append(Weakening("scope_narrowed", rel, "guard.yml deleted (falls back to the harness default)"))
        return
    b, h = _yaml(base) or {}, _yaml(head) or {}
    if not isinstance(h, dict):
        raise _Unreadable("guard.yml is not a mapping")
    for key, val in h.items():
        if "allowlist" in str(key) and isinstance(val, list):
            new = [v for v in val if v not in (b.get(key) or [])]
            if new:
                out.append(Weakening("allowlist_added", rel, f"{key}: {len(new)} added"))
    for key in ("key_file_extensions", "content_checked_key_extensions"):
        gone = [v for v in (b.get(key) or []) if v not in (h.get(key) or [])]
        if gone:
            out.append(Weakening("scope_narrowed", rel, f"{key}: {', '.join(map(str, gone))[:120]} removed"))
    if b.get("pem_private_key_marker") != h.get("pem_private_key_marker") and "pem_private_key_marker" in b:
        out.append(Weakening("scope_narrowed", rel, "pem_private_key_marker changed"))


# ---------------------------------------------------------------- the check registry and the lock table


def _checks(doc) -> dict:
    out = {}
    if not isinstance(doc, dict):
        return out
    for wf, body in (doc.get("workflows") or {}).items():
        for c in (body or {}).get("checks") or []:
            if isinstance(c, dict) and c.get("id"):
                out[str(c["id"])] = (wf, c)
    return out


def _skip_allowlist(doc) -> dict:
    out = {}
    for e in (doc.get("skip_allowlist") or []) if isinstance(doc, dict) else []:
        if isinstance(e, dict):
            out[str(e.get("check"))] = str(e.get("expires"))
    return out


def _rule_registry(rel, base, head, out):
    if _name(rel) != "checks.yml" or base is None:
        return
    bd, hd = _yaml(base), (_yaml(head) if head is not None else {})
    bs, hs = _skip_allowlist(bd), _skip_allowlist(hd)
    for cid, exp in hs.items():
        if cid not in bs or exp > bs[cid]:
            out.append(Weakening("allowlist_added", rel, f"skip_allowlist: {cid} (expires {exp})"))
    b, h = _checks(bd), _checks(hd)
    for cid, (wf, c) in b.items():
        if cid not in h:
            out.append(Weakening("registry_check_removed", rel, cid))
            continue
        hc = h[cid][1]
        for flag in ("optional", "planned"):
            if hc.get(flag) and not c.get(flag):
                out.append(Weakening("registry_check_optional", rel, f"{cid}: {flag}: true"))
        # Recheck of #325 (M1): requires, events and job decide where and when a check is expected at all
        # (requires: central takes it out of every product repo's verdict, events: [push] off every pull
        # request). Any change to them on an existing check is a person's change.
        for key in ("requires", "events", "job"):
            if c.get(key) != hc.get(key):
                out.append(Weakening("registry_check_optional", rel, f"{cid}: {key} changed ({c.get(key)!r} to {hc.get(key)!r})"))
        if h[cid][0] != wf:
            out.append(Weakening("registry_check_removed", rel, f"{cid}: moved from {wf} to {h[cid][0]}"))


# 4.0.0-beta.7 (the beta group): copies of policy.py's fragment folders and id rule (the integrity jobs import
# this module and never policy.py; test_400_b7c_agent_route checks they agree). Paths are repo-relative.
REGISTRY_FILE = "harness/config/checks.yml"
CORE_FRAGMENT_DIR = "harness/config/checks.d/"
BETA_ROOT = "harness/beta/"
BETA_FRAGMENT_DIR = BETA_ROOT + "checks.d/"
FRAGMENT_ID = re.compile(r"^[A-Za-z0-9]+(-[A-Za-z0-9]+)*$")
FRAGMENT_ID_MAX = 40
RESERVED_IDS = frozenset({"HX-POLICY", "HX-RESULTS"})


def is_core_fragment(rel: str) -> bool:
    p = agentpaths.norm(rel) or ""
    return p.startswith(CORE_FRAGMENT_DIR) and "/" not in p[len(CORE_FRAGMENT_DIR):]


def is_beta_fragment(rel: str) -> bool:
    p = agentpaths.norm(rel) or ""
    return p.startswith(BETA_FRAGMENT_DIR) and "/" not in p[len(BETA_FRAGMENT_DIR):]


def is_registry_file(rel: str) -> bool:
    """checks.yml, a core fragment or a beta fragment of the harness repo."""
    return (agentpaths.norm(rel) or "") == REGISTRY_FILE or is_core_fragment(rel) or is_beta_fragment(rel)


def id_problem(cid) -> str:
    """'' when cid may name a new check (policy.FRAGMENT_ID's rule), else why not."""
    if not isinstance(cid, str):
        return "the id is not a plain string"
    if not FRAGMENT_ID.match(cid) or len(cid) > FRAGMENT_ID_MAX:
        return (f"the id {cid[:60]!r} is not letters and digits in parts joined by single hyphens, at most "
                f"{FRAGMENT_ID_MAX} characters")
    if cid.upper() in RESERVED_IDS:
        return f"the id {cid} is one of the gate's own rows"
    return ""


def _registry_entries(rel: str, text: str | None) -> dict:
    """check id -> (stage, entry) for one registry file (checks.yml: every workflow's checks; a fragment: its
    one entry). The folder decides the stage (policy J2). Unparseable: _Unreadable."""
    if text is None:
        return {}
    doc = _yaml(text)
    if (agentpaths.norm(rel) or "") == REGISTRY_FILE:
        return {cid: ("core", c) for cid, (_, c) in _checks(doc).items()}
    if not isinstance(doc, dict) or not doc.get("id"):
        return {}
    return {str(doc["id"]): ("beta" if is_beta_fragment(rel) else "core", doc)}


def _gate_mode(entry: dict) -> str:
    return str(entry.get("mode") or "full").strip().lower()


def _registry_stage(base_root: Path, head_root: Path, changed: set, out: list, notices: list | None = None) -> None:
    """The beta group's registry rules, across the changed registry files (an id can move between files):
    stage_lowered (core on the base, beta on the head), warn_until_extended (a core check that exists on the
    base gains a warn_until, has it moved later, or has `added` moved later), full_to_light and light_removed
    (the gate mode of a core check that exists on both sides), registry_check_removed and
    registry_check_optional for a core fragment (checks.yml has _rule_registry). A beta check gone from the
    head is a notice (beta_removed). Only the changed files are read, so an id in an unchanged file is the
    same on both sides."""
    base: dict = {}
    head: dict = {}
    where: dict = {}
    for rel in sorted(changed):
        if not is_registry_file(rel):
            continue
        for side, root, acc in (("base", base_root, base), ("head", head_root, head)):
            for cid, v in _registry_entries(rel, _text(root, rel)).items():
                acc[cid] = v
                if side == "base":
                    where[cid] = rel
    for cid, (bstage, b) in sorted(base.items()):
        h = head.get(cid)
        src = where[cid]
        if bstage == "beta":
            if h is None and notices is not None:
                notices.append(Weakening("beta_removed", src, f"{cid}: a beta check is gone (it never blocked)"))
            continue
        if h is None:
            if is_core_fragment(src):
                out.append(Weakening("registry_check_removed", src, cid))
            continue
        hstage, hc = h
        if hstage == "beta":
            out.append(Weakening("stage_lowered", src, f"{cid}: core to beta (a beta check never blocks)"))
            continue
        if is_core_fragment(src):
            for flag in ("optional", "planned"):
                if hc.get(flag) and not b.get(flag):
                    out.append(Weakening("registry_check_optional", src, f"{cid}: {flag}: true"))
            for key in ("requires", "events", "job", "workflow"):
                if b.get(key) != hc.get(key):
                    out.append(Weakening("registry_check_optional", src, f"{cid}: {key} changed ({b.get(key)!r} to "
                                                                         f"{hc.get(key)!r})"))
        bw, hw = b.get("warn_until"), hc.get("warn_until")
        if bw is None and hw is not None:
            out.append(Weakening("warn_until_extended", src, f"{cid}: warn_until {hw} added (the check warns until then)"))
        elif bw is not None and hw is not None and _later(bw, hw):
            out.append(Weakening("warn_until_extended", src, f"{cid}: warn_until {bw} -> {hw}"))
        if b.get("added") is not None and _later(b.get("added"), hc.get("added")) and hc.get("added") is not None:
            out.append(Weakening("warn_until_extended", src, f"{cid}: added {b.get('added')} -> {hc.get('added')} (the "
                                                             "warn_until cap counts from it)"))
        bm, hm = _gate_mode(b), _gate_mode(hc)
        if bm == "full" and hm == "light":
            out.append(Weakening("full_to_light", src, f"{cid}: mode full -> light (a person decides what runs in the "
                                                       "light gate)"))
        elif bm == "light" and hm != "light":
            out.append(Weakening("light_removed", src, f"{cid}: mode light -> {hm} (no longer runs in the light gate)"))


def notices(base_root: Path, head_root: Path, changed: list) -> list:
    """list[Weakening] of NOTICE_RULES for the changed paths: shown, never a weakening (4.0.0-beta.7)."""
    out: list = []
    try:
        _registry_stage(Path(base_root), Path(head_root), {str(c) for c in changed if agentpaths.norm(str(c))},
                        [], out)
    except _Unreadable:
        pass        # detect reports the unreadable file
    return out


# policy.py names: the set may only grow (SHRINK), may only shrink (GROW), number may only go down.
LOCK_SETS_SHRINK = ("LOCKED", "NEW_ALWAYS_BLOCKS", "NEVER_WARN_ONLY", "SECRET_CHECKS", "CAPPED_BASELINES",
                    "BACKLOG_NEEDS_DATE")
LOCK_SETS_GROW = ("PERMANENT_WARN_OK",)
LOCK_NUMBERS = ("MAX_WARN_DAYS",)
LOCK_DICTS = ("MAX_LIFE_DAYS", "MAX_LIFE_DAYS_BY_CHECK")
# Frozen: any change at all is the lock table changing (botpr: protected_path). UNLISTED_4_0 gives a
# check a repo does not list a mode other than block; an agent-added check gets block-new from
# agent-added.yml instead (D14), never from here.
LOCK_FROZEN = ("UNLISTED_4_0",)
# Dated (beta.6, B7): check id -> (date(Y, M, D), note). The check warns until the date when a repo's
# rollout.yml does not list it. A later date, a new entry, an entry or the table removed, or a value that
# is not a fixed date(...) is a weakening; an earlier date is not, and the note is not compared.
# (LOCK_FROZEN alone would not see a date: _literal reads every date(...) call as the same marker.)
LOCK_DATED = ("UNLISTED_DATED",)
LOCK_NAMES = LOCK_SETS_SHRINK + LOCK_SETS_GROW + LOCK_NUMBERS + LOCK_DICTS + LOCK_FROZEN + LOCK_DATED
_NOT_A_DATE = "<not a fixed date>"


def policy_constants(text: str | None) -> dict:
    """The lock-table constants of a policy.py source, as plain values (missing names left out)."""
    if text is None:
        return {}
    try:
        tree = ast.parse(text)
    except SyntaxError as exc:
        raise _Unreadable(f"policy.py does not parse ({exc.msg})") from None
    except (RecursionError, MemoryError, ValueError) as exc:
        raise _Unreadable(f"policy.py cannot be read ({type(exc).__name__})") from None
    out = {}
    try:
        facts = _Bindings(tree)
    except RecursionError:
        raise _Unreadable("policy.py cannot be read (nested too deeply)") from None
    plain_date = facts.date_is_datetimes()
    for node in tree.body:
        targets = []
        if isinstance(node, ast.Assign):
            targets, value = node.targets, node.value
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            targets, value = [node.target], node.value
        for t in targets:
            if isinstance(t, ast.Name) and t.id in LOCK_DATED:
                out[t.id] = _dated(value) if plain_date else _NOT_A_DATE
            elif isinstance(t, ast.Name) and t.id in LOCK_NAMES:
                out[t.id] = _literal(value)
    for name in list(out):
        if not facts.only_its_literal(name):
            out[name] = _NOT_A_DATE if name in LOCK_DATED else (_CHANGED,)
    return out


_CHANGED = "<not only its literal>"
# Builtins that copy or read what they are given (never keep or change it).
_READERS = frozenset({"sorted", "len", "set", "frozenset"})
_READ_METHODS = frozenset({"get", "items", "keys", "values"})
# Anything that can reach a module name without naming it: then no binding count holds.
_REACHERS = frozenset({"globals", "vars", "locals", "exec", "eval", "setattr", "delattr", "__import__", "compile",
                       "builtins", "__builtins__", "importlib", "sys"})


class _Bindings:
    """How a module binds and uses its names (beta.6, B7 review): one walk, scope-aware.

    A name is bound at module level by any Store or Del of it outside a function or class body (any
    statement, nested or not, tuple, walrus and for targets included), an import or a star import, a
    def or class, an except or match capture, or a `global` statement anywhere. A lock table is read
    as its literal only when the module binds it exactly once, by one top-level `NAME = literal`, never
    names it in `global`, and only reads it where it is used (an item, `in`, a read-only method, a copying
    builtin, iteration, an operator; a number may be read anywhere). A star import or a call that reaches names indirectly (globals(), exec, setattr
    and the like) makes no name reliable."""

    def __init__(self, tree):
        self.count: Counter = Counter()          # module-level bindings
        self.top_literal: Counter = Counter()    # top-level NAME = value / NAME: T = value
        self.date_import = 0                     # top-level `from datetime import date` (unaliased)
        self.globals: set = set()
        self.loose_use: set = set()              # a lock name used where it could be kept or changed
        self.poisoned = False
        for node in tree.body:
            if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
                tg = node.targets if isinstance(node, ast.Assign) else [node.target]
                if len(tg) == 1 and isinstance(tg[0], ast.Name):
                    self.top_literal[tg[0].id] += 1
            if isinstance(node, ast.ImportFrom) and node.module == "datetime" and node.level == 0:
                self.date_import += sum(1 for a in node.names if a.name == "date" and a.asname is None)
        self._parents = {}
        for parent in ast.walk(tree):
            for child in ast.iter_child_nodes(parent):
                self._parents[child] = parent
        self._visit(tree, local=False)

    def _bind(self, name: str, local: bool, declared: set):
        if not local or name in declared:
            self.count[name] += 1

    def _visit(self, node, local: bool, declared: frozenset = frozenset()):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            if not isinstance(node, ast.Lambda):
                self._bind(node.name, local, declared)
                for d in node.decorator_list:
                    self._visit(d, local, declared)
            if not isinstance(node, ast.ClassDef):
                for d in node.args.defaults + [x for x in node.args.kw_defaults if x is not None]:
                    self._visit(d, local, declared)
            inner = frozenset(n for sub in ast.walk(node) if isinstance(sub, (ast.Global, ast.Nonlocal)) for n in sub.names)
            body = node.body if isinstance(node.body, list) else [node.body]
            extra = node.bases + [k.value for k in node.keywords] if isinstance(node, ast.ClassDef) else []
            for x in extra:
                self._visit(x, local, declared)
            for stmt in body:
                self._visit(stmt, True, inner)
            return
        if isinstance(node, (ast.Global, ast.Nonlocal)):
            for n in node.names:
                self.globals.add(n)
                self.count[n] += 1
        elif isinstance(node, ast.Name):
            if isinstance(node.ctx, (ast.Store, ast.Del)):
                self._bind(node.id, local, declared)
            elif node.id in LOCK_NAMES and node.id not in LOCK_NUMBERS and not self._read_only(node):
                # (a number cannot be changed through another name: any read of it is fine)
                self.loose_use.add(node.id)
            elif node.id in _REACHERS:
                self.poisoned = True
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            for a in node.names:
                if a.name == "*" or a.name.split(".")[0] in _REACHERS or (
                        isinstance(node, ast.ImportFrom) and (node.module or "").split(".")[0] in _REACHERS):
                    self.poisoned = True
                else:
                    self._bind(a.asname or a.name.split(".")[0], local, declared)
        elif isinstance(node, ast.ExceptHandler) and node.name:
            self._bind(node.name, local, declared)
        elif isinstance(node, (ast.MatchAs, ast.MatchStar)) and node.name:
            self._bind(node.name, local, declared)
        elif isinstance(node, ast.MatchMapping) and node.rest:
            self._bind(node.rest, local, declared)
        elif isinstance(node, ast.Attribute) and node.attr in ("__dict__", "modules", "__globals__", "f_globals",
                                                               "__builtins__"):
            self.poisoned = True
        for child in ast.iter_child_nodes(node):
            self._visit(child, local, declared)

    def _read_only(self, node) -> bool:
        """A Load of a lock table that cannot keep or change it."""
        p = self._parents.get(node)
        if isinstance(p, ast.Subscript) and p.value is node:
            return isinstance(p.ctx, ast.Load)
        if isinstance(p, ast.Compare) and node in p.comparators:
            return all(isinstance(op, (ast.In, ast.NotIn)) for op in p.ops)
        if isinstance(p, ast.Attribute) and p.value is node and p.attr in _READ_METHODS:
            return isinstance(self._parents.get(p), ast.Call) and self._parents[p].func is p
        if isinstance(p, ast.Call) and node in p.args and isinstance(p.func, ast.Name) and p.func.id in _READERS:
            return True
        if isinstance(p, (ast.For, ast.comprehension)) and p.iter is node:
            return True
        if isinstance(p, (ast.BinOp, ast.FormattedValue)):
            return True
        return False

    def only_its_literal(self, name: str) -> bool:
        return (not self.poisoned and name not in self.globals and name not in self.loose_use
                and self.count[name] == 1 and self.top_literal[name] == 1)

    def date_is_datetimes(self) -> bool:
        """`date` is bound once in the module, by a top-level `from datetime import date`."""
        return not self.poisoned and "date" not in self.globals and self.count["date"] == 1 and self.date_import == 1


def _fixed_date(node):
    """A date(Y, M, D) call (the bare name, as policy.py imports it) with three whole numbers, as a date;
    else None."""
    from datetime import date
    if not (isinstance(node, ast.Call) and not node.keywords and len(node.args) == 3):
        return None
    if not (isinstance(node.func, ast.Name) and node.func.id == "date"):
        return None
    if not all(isinstance(a, ast.Constant) and type(a.value) is int for a in node.args):
        return None
    try:
        return date(*(a.value for a in node.args))
    except ValueError:
        return None


def _dated(node):
    """A dated table (LOCK_DATED) as {check id: date or _NOT_A_DATE}, or _NOT_A_DATE for the whole table
    when it is not a dict literal with plain string keys."""
    if not isinstance(node, ast.Dict) or any(not (isinstance(k, ast.Constant) and isinstance(k.value, str)) for k in node.keys):
        return _NOT_A_DATE
    out = {}
    for k, v in zip(node.keys, node.values):
        first = v.elts[0] if isinstance(v, ast.Tuple) and v.elts else None
        out[k.value] = _fixed_date(first) or _NOT_A_DATE
    return out


def _dated_weaker(name: str, bv, hv) -> list:
    """Why a dated table is weaker on the head: [] when every head date is the base's or earlier and no
    entry is added or removed."""
    if not isinstance(hv, dict):
        return [f"{name}: not a table of fixed dates"]
    if not isinstance(bv, dict):
        return [f"{name} changed"] if hv != bv else []
    out = []
    for cid in sorted(set(bv) | set(hv)):
        old, new = bv.get(cid), hv.get(cid)
        if cid not in hv:
            out.append(f"{name}[{cid}] removed")
        elif cid not in bv:
            out.append(f"{name}[{cid}] added ({new})")
        elif new == _NOT_A_DATE:
            out.append(f"{name}[{cid}]: {old} -> {new}")
        elif old == _NOT_A_DATE:
            out.append(f"{name}[{cid}]: {old} -> {new} (the base date could not be read)")
        elif new > old:
            out.append(f"{name}[{cid}]: {old} -> {new} (later)")
    return out


def _literal(node):
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in ("frozenset", "set", "tuple"):
        if not node.args:
            return frozenset()
        return frozenset(_literal(node.args[0]) or ())
    try:
        v = ast.literal_eval(node)
    except (ValueError, TypeError, SyntaxError):
        return ("<not a literal>",)   # compared as a change: never equal to a literal
    if isinstance(v, (set, frozenset, list, tuple)):
        return frozenset(v)
    return v


def _rule_policy(rel, base, head, out):
    if (agentpaths.norm(rel) or "") != agentpaths.POLICY_FILE or base is None:
        return
    b, h = policy_constants(base), policy_constants(head)
    for name in LOCK_NAMES:
        bv, hv = b.get(name), h.get(name)
        if name in LOCK_DATED:
            if bv is None and hv is None:
                continue
            if hv is None:
                out.append(Weakening("lock_set_smaller", rel, f"{name} removed"))
                continue
            for why in _dated_weaker(name, bv if bv is not None else {}, hv):
                out.append(Weakening("lock_set_smaller", rel, why[:200]))
            continue
        if bv is None:
            continue
        if hv is None:
            out.append(Weakening("lock_set_smaller", rel, f"{name} removed"))
        elif isinstance(hv, tuple):
            out.append(Weakening("lock_set_smaller", rel, f"{name}: not only a literal table ({hv[0]})"))
        elif name in LOCK_SETS_SHRINK and isinstance(bv, frozenset):
            gone = bv - hv if isinstance(hv, frozenset) else bv
            if gone:
                out.append(Weakening("lock_set_smaller", rel, f"{name}: {', '.join(sorted(map(str, gone)))[:150]} removed"))
        elif name in LOCK_SETS_GROW and isinstance(bv, frozenset):
            new = hv - bv if isinstance(hv, frozenset) else {"<changed>"}
            if new:
                out.append(Weakening("lock_set_smaller", rel, f"{name}: {', '.join(sorted(map(str, new)))[:150]} added"))
        elif name in LOCK_NUMBERS:
            if not isinstance(hv, (int, float)) or hv > bv:
                out.append(Weakening("lock_set_smaller", rel, f"{name}: {bv} -> {hv}"))
        elif name in LOCK_FROZEN:
            if hv != bv:
                out.append(Weakening("lock_set_smaller", rel, f"{name} changed"))
        elif name in LOCK_DICTS and isinstance(bv, dict):
            if not isinstance(hv, dict):
                out.append(Weakening("lock_set_smaller", rel, f"{name} changed"))
                continue
            for k, v in hv.items():
                old = bv.get(k)
                if v is not None and (old is None or (isinstance(v, (int, float)) and isinstance(old, (int, float)) and v > old)):
                    out.append(Weakening("lock_set_smaller", rel, f"{name}[{k}]: {old} -> {v}"))
            for k, v in bv.items():
                if v is not None and hv.get(k, "<gone>") is None:
                    out.append(Weakening("lock_set_smaller", rel, f"{name}[{k}]: {v} -> no limit"))


def _rule_locked_rules(rel, base, head, out):
    if _name(rel) != "locked-rules.yml" or base is None:
        return
    gone = _removed_lines(base, head)
    if gone:
        out.append(Weakening("lock_set_smaller", rel, f"{len(gone)} line(s) removed or changed"))


# ---------------------------------------------------------------- scanner settings: Gitleaks and Semgrep rules


def _allowlist_items(node, rule: str = "", inside: bool = False) -> set:
    """Every value under an allowlist table of a Gitleaks config, as (rule id, key, value) strings."""
    out = set()
    if isinstance(node, dict):
        rid = str(node.get("id") or rule)
        for k, v in node.items():
            here = inside or "allowlist" in str(k).lower()
            if here and not isinstance(v, (dict, list)):
                out.add(json.dumps([rid, str(k), v], sort_keys=True, default=str))
            else:
                out |= _allowlist_items(v, rid, here)
    elif isinstance(node, list):
        for x in node:
            if inside and not isinstance(x, (dict, list)):
                out.add(json.dumps([rule, "", x], sort_keys=True, default=str))
            else:
                out |= _allowlist_items(x, rule, inside)
    return out


def _allowlist_tables(node, rule: str = "") -> list:
    """(rule id, table) for every allowlist table of a Gitleaks config ("" for the global ones)."""
    out = []
    if isinstance(node, dict):
        rid = str(node.get("id") or rule)
        for k, v in node.items():
            tables = v if isinstance(v, list) else [v]
            if "allowlist" in str(k).lower():
                out += [(rid, t) for t in tables if isinstance(t, dict)]
            else:
                for t in tables:
                    if isinstance(t, (dict, list)):
                        out += _allowlist_tables(t, rid)
    elif isinstance(node, list):
        for x in node:
            out += _allowlist_tables(x, rule)
    return out


def _table_narrower(new, old) -> bool:
    """The head table (rule, table) lets through no more than the base one: the same rule and non-list
    keys; every list a subset of the base's (fewer alternatives). An AND table keeps every part the base
    has (a part dropped from an AND widens it); targetRules is kept whenever the base has it."""
    (nr, n), (orr, o) = new, old
    if nr != orr:
        return False
    is_and = str(o.get("condition", "")).strip().upper() == "AND"
    if (str(n.get("condition", "")).strip().upper() == "AND") != is_and:
        return False
    for k in set(n) | set(o):
        nv, ov = n.get(k), o.get(k)
        if isinstance(ov, list) or isinstance(nv, list):
            if nv is None and (is_and or k == "targetRules"):
                return False
            if nv is not None and not isinstance(nv, list):
                return False
            if not set(map(str, nv or [])) <= set(map(str, ov or [])):
                return False
            if k == "targetRules" and ov and not nv:
                return False
        elif k not in ("description", "condition") and nv != ov:
            return False
    return True


def _and_allowlists(node, rule: str = "") -> Counter:
    """How many allowlist tables with condition = "AND" each rule id has ("" for the global ones)."""
    out: Counter = Counter()
    if isinstance(node, dict):
        rid = str(node.get("id") or rule)
        for k, v in node.items():
            tables = v if isinstance(v, list) else [v]
            if "allowlist" in str(k).lower():
                for t in tables:
                    if isinstance(t, dict) and str(t.get("condition", "")).strip().upper() == "AND":
                        out[rid or "<global>"] += 1
            for t in tables:
                if isinstance(t, (dict, list)):
                    out += _and_allowlists(t, rid)
    elif isinstance(node, list):
        for x in node:
            out += _and_allowlists(x, rule)
    return out


def _toml(text: str | None, rel: str):
    if text is None:
        return None
    try:
        return tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise _Unreadable(f"not valid TOML ({exc})"[:120]) from None


def _rule_gitleaks(rel, base, head, out):
    """A Gitleaks config (gitleaks.toml): an allowlist grows, a rule goes, the default rules go."""
    n = _name(rel)
    if not (n == "gitleaks.toml" or n.endswith(".gitleaks.toml") or n == ".gitleaks.toml") or head is None:
        return
    b, h = _toml(base, rel) or {}, _toml(head, rel) or {}
    new = _allowlist_items(h) - _allowlist_items(b)
    if new:
        out.append(Weakening("allowlist_added", rel, f"{len(new)} allowlist value(s) added"))
    # Review of #329, S1: each head allowlist table must be no wider than some base table of the same rule.
    wider = [t for t in _allowlist_tables(h) if not any(_table_narrower(t, o) for o in _allowlist_tables(b))]
    if wider:
        out.append(Weakening("allowlist_added", rel, f"{len(wider)} allowlist table(s) wider than any base table "
                                                     "(a part moved, targetRules removed, or values swapped)"))
    # PR318-N1: an allowlist with condition = "AND" drops a finding only when every part matches; without
    # it (OR, Gitleaks' default) any one part does, so removing the AND widens the allowlist.
    lost_and = _and_allowlists(b) - _and_allowlists(h)
    if lost_and:
        out.append(Weakening("allowlist_added", rel, f'condition = "AND" removed: {", ".join(sorted(lost_and))[:120]}'))
    ids = lambda d: {str(r.get("id")) for r in (d.get("rules") or []) if isinstance(r, dict)}   # noqa: E731
    gone = ids(b) - ids(h)
    if gone:
        out.append(Weakening("scope_narrowed", rel, f"rules removed: {', '.join(sorted(gone))[:120]}"))
    # A rule kept by id with its regex, path, keywords, entropy or secret group changed can match less
    # (review of #318 M4: `{36}` made `{360}` in the vendored defaults). Allowlists are judged above; the
    # description is text only.
    def defs(d):
        return {str(r.get("id")): {k: v for k, v in r.items() if k not in ("allowlists", "description")}
                for r in (d.get("rules") or []) if isinstance(r, dict)}
    bd, hd = defs(b), defs(h)
    changed = sorted(i for i in set(bd) & set(hd) if bd[i] != hd[i])
    if changed:
        out.append(Weakening("scope_narrowed", rel, f"rules changed: {', '.join(changed)[:120]}"))
    be, he = b.get("extend") or {}, h.get("extend") or {}
    if be.get("useDefault") and not he.get("useDefault"):
        out.append(Weakening("scope_narrowed", rel, "extend.useDefault turned off"))
    # 4.0.0-beta.5: the harness config extends a vendored copy of the default rules by path. A path
    # that goes or points elsewhere drops or swaps every default rule; the vendored file is a
    # gitleaks.toml too, so a rule removed or an allowlist grown there is caught above.
    if be.get("path") and he.get("path") != be.get("path"):
        out.append(Weakening("scope_narrowed", rel, f"extend.path changed from {str(be.get('path'))[:80]}"))
    dis = set(map(str, he.get("disabledRules") or [])) - set(map(str, be.get("disabledRules") or []))
    if dis:
        out.append(Weakening("scope_narrowed", rel, f"extend.disabledRules: {', '.join(sorted(dis))[:120]} added"))


# The vendored copy of Gitleaks' default rules that the harness config extends (4.0.0-beta.5).
GITLEAKS_DEFAULT = "harness/github/pr-gate/PR-04-gitleaks/default/gitleaks.toml"


def _gitleaks_default_ids_reused(base_root: Path, head_root: Path, changed: set, out: list) -> None:
    """Review of #329, S2: under [extend], Gitleaks merges a rule over the default rule with the same id, so
    a rule added with a default rule's id can replace that rule's regex. The default ids come from the
    file extend.path names in the base (repo-relative), else the base's vendored copy, else the harness's own."""
    own = Path(__file__).resolve().parents[2] / "github/pr-gate/PR-04-gitleaks/default/gitleaks.toml"
    for rel in sorted(changed):
        n = _name(rel)
        if not (n == "gitleaks.toml" or n.endswith(".gitleaks.toml")):
            continue
        base, head = _text(base_root, rel), _text(head_root, rel)
        if head is None:
            continue
        b, h = _toml(base, rel) or {}, _toml(head, rel) or {}
        ext = h.get("extend") if isinstance(h.get("extend"), dict) else None
        if ext is None:
            continue
        ids = lambda d: {str(r.get("id")) for r in (d.get("rules") or []) if isinstance(r, dict)}  # noqa: E731
        added = ids(h) - ids(b)
        if not added:
            continue
        bext = b.get("extend") if isinstance(b.get("extend"), dict) else {}
        cands = [str(x).lstrip("/") for x in (bext.get("path"), ext.get("path")) if x]
        root = base_root.resolve()
        files = [(root / c).resolve() for c in cands] + [root / GITLEAKS_DEFAULT]
        files = [f for f in files if f.is_relative_to(root)] + [own]
        src = next((f for f in files if f.is_file()), None)
        if src is None:
            continue
        try:
            dflt = ids(tomllib.loads(src.read_text(encoding="utf-8", errors="replace")))
        except (tomllib.TOMLDecodeError, ValueError):
            continue
        reused = sorted(added & dflt)
        if reused:
            out.append(Weakening("scope_narrowed", rel, f"a rule added under [extend] reuses a default rule id "
                                                        f"(it replaces that rule): {', '.join(reused)[:120]}"))


def _is_rule_file(rel: str) -> bool:
    p = agentpaths.norm(rel) or ""
    return p.endswith((".yml", ".yaml")) and ("/rules/" in f"/{p}" or "semgrep" in p)


def _rule_scanner_rules(rel, base, head, out):
    """A Semgrep-style rule file (a `rules:` list of rules with ids): a rule goes, or a rule's
    `paths.exclude` grows."""
    if not _is_rule_file(rel) or base is None:
        return
    b = _yaml(base)
    h = _yaml(head) if head is not None else {}

    def rules(doc):
        if not isinstance(doc, dict) or not isinstance(doc.get("rules"), list):
            return None
        return {str(r.get("id")): r for r in doc["rules"] if isinstance(r, dict) and r.get("id")}
    br, hr = rules(b), rules(h)
    if br is None:
        return
    hr = hr or {}
    gone = set(br) - set(hr)
    if gone:
        out.append(Weakening("scope_narrowed", rel, f"rules removed: {', '.join(sorted(gone))[:120]}"))
    for rid, r in hr.items():
        bp = (br.get(rid) or {}).get("paths") or {}
        hp = r.get("paths") or {}
        if not isinstance(hp, dict):
            continue
        new = [x for x in _items(hp.get("exclude")) if x not in _items(bp.get("exclude") if isinstance(bp, dict) else None)]
        if new:
            out.append(Weakening("allowlist_added", rel, f"{rid}: paths.exclude: {len(new)} added"))
        if "include" in hp and hp.get("include") != (bp.get("include") if isinstance(bp, dict) else None):
            out.append(Weakening("scope_narrowed", rel, f"{rid}: paths.include changed"))


# ---------------------------------------------------------------- Python: a name defined twice


def _decorator_name(d) -> str:
    d = d.func if isinstance(d, ast.Call) else d
    return d.attr if isinstance(d, ast.Attribute) else (d.id if isinstance(d, ast.Name) else "")


def _no_bom(text: str) -> str:
    """Without one leading UTF-8 byte order mark: Python compiles a file saved with one (Visual Studio
    does), ast.parse of the decoded text does not (review of #320 M3)."""
    return text[1:] if text.startswith("\ufeff") else text


def _top_level_defs(text: str | None, rel: str) -> Counter:
    """How often each top-level function or class name is bound at the top of a Python module (a
    def, a class, or a plain assignment to the same name)."""
    if text is None:
        return Counter()
    try:
        tree = ast.parse(_no_bom(text))
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return Counter()     # a changed head that does not parse is unreadable (_rule_python_redefined)
    defs = Counter()
    names = set()
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            if node.name == "_" or any(_decorator_name(d) in ("overload", "register") for d in node.decorator_list):
                continue       # typing.overload stubs and singledispatch registrations repeat a name on purpose
            defs[node.name] += 1
            names.add(node.name)
    for node in tree.body:
        targets = node.targets if isinstance(node, ast.Assign) else ([node.target] if isinstance(node, ast.AnnAssign) else [])
        for t in targets:
            if isinstance(t, ast.Name) and t.id in names:
                defs[t.id] += 1
    return defs


def _rule_python_redefined(rel, base, head, out):
    """A function or class bound twice at the top of a module: the second one silently replaces the
    first, so an appended `def parse_x(...)` that always passes would take over the real parser."""
    if head is None or not _name(rel).endswith(".py"):
        return
    if head != base:
        try:
            ast.parse(_no_bom(head))
        except (SyntaxError, ValueError, RecursionError, MemoryError) as exc:
            # SEC11-1 audit: a file the guard cannot parse cannot be compared (an empty count would pass
            # it), so it is unreadable, never a pass.
            raise _Unreadable(f"Python file does not parse ({getattr(exc, 'msg', None) or type(exc).__name__})") from None
    b, h = _top_level_defs(base, rel), _top_level_defs(head, rel)
    more = sorted(n for n, c in h.items() if c > 1 and c > b.get(n, 0))
    if more:
        out.append(Weakening("name_redefined", rel, f"defined more than once: {', '.join(more)[:120]}"))


# ---------------------------------------------------------------- rollout

_WARN_UNTIL = re.compile(r"^warn-until:(\d{4}-\d{2}-\d{2})$")
_MODE_RANK = {"block": 3, "block-new": 2, "warn": 0}


def _mode_key(mode) -> tuple:
    """(rank, date): higher is stricter; warn-until sits between block-new and warn, an earlier date stricter."""
    m = str(mode or "").strip()
    if m in _MODE_RANK:
        return (_MODE_RANK[m], "")
    w = _WARN_UNTIL.match(m)
    if w:
        return (1, w.group(1))
    return (-1, m)   # unknown: never stricter than anything


def _looser(base_mode, head_mode) -> bool:
    b, h = _mode_key(base_mode), _mode_key(head_mode)
    if h[0] != b[0]:
        return h[0] < b[0]
    if h[0] == 1:
        return h[1] > b[1]
    return h[0] == -1 and b != h


_ISO_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def _as_date(v):
    """A rollout date as policy.to_date reads it (a YAML date, or YYYY-MM-DD text); None when it is not one."""
    from datetime import date, datetime
    if isinstance(v, datetime):
        return v.date()
    if isinstance(v, date):
        return v
    if isinstance(v, str) and _ISO_DATE.match(v):
        try:
            return date.fromisoformat(v)
        except ValueError:
            return None
    return None


def _later(b, h) -> bool:
    """A date moved later or removed. Both sides compare as dates (a YAML date and the same day written as
    text are equal); a head value that is not a date is later (fail closed)."""
    if b is None:
        return False
    if h is None:
        return True
    if h == b or str(h) == str(b):
        return False
    bd, hd = _as_date(b), _as_date(h)
    if hd is None:
        return True
    if bd is None:
        return str(h) != str(b)
    return hd > bd


# policy.Rollout.gate's own defaults for two unlisted checks (code, not a lock table). The integrity
# jobs never import policy.py, so they are repeated here; a test keeps _unlisted equal to Rollout.gate.
_UNLISTED_IN_CODE = {"WF-02": "block-new", "GH-ACCESS": "block-new"}


def _unlisted(gid: str) -> dict:
    """The mode the gate uses for a check rollout.yml does not list, as a gates entry (beta.6): as
    policy.Rollout.gate with no entry, in its order: WF-02 and GH-ACCESS block-new, UNLISTED_4_0,
    UNLISTED_DATED's warn-until date, the agent-added registry's block-new with a backlog date, else block.
    Read as data from the running (base) code's policy.py and the harness's own registry. An entry taken
    out of rollout.yml is compared with this, not with `default` (always block)."""
    from . import paths
    try:
        consts = policy_constants(Path(__file__).resolve().with_name("policy.py").read_text(encoding="utf-8"))
        registry = strict_load((paths.central_config() / "agent-added.yml").read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, _Unreadable) as exc:
        raise _Unreadable(f"the unlisted modes cannot be read ({exc})") from None
    except yaml.YAMLError as exc:
        raise _Unreadable(f"the agent-added registry does not parse ({type(exc).__name__}): the unlisted modes "
                          "cannot be read") from None
    for name in ("UNLISTED_4_0", "UNLISTED_DATED", "LOCKED", "NEW_ALWAYS_BLOCKS"):
        v = consts.get(name)
        if not isinstance(v, (dict, frozenset)) or (isinstance(v, dict) and _NOT_A_DATE in v.values()):
            # The running code's own table is not its literal: the unlisted modes are unknown (fail closed).
            raise _Unreadable(f"the running policy.py's {name} is not a literal table: the unlisted modes cannot be read")
    gid = str(gid)
    if gid in _UNLISTED_IN_CODE:
        return {"mode": _UNLISTED_IN_CODE[gid]}
    u4 = consts.get("UNLISTED_4_0")
    if isinstance(u4.get(gid), tuple) and u4[gid]:
        return {"mode": str(u4[gid][0])}
    ud = consts.get("UNLISTED_DATED")
    if isinstance(ud, dict) and gid in ud:
        d = ud[gid]
        return {"mode": f"warn-until:{d.isoformat()}"}
    locked = consts.get("LOCKED")
    if gid not in locked:
        found = None
        for e in (registry.get("checks") if isinstance(registry, dict) else None) or []:
            if isinstance(e, dict) and str(e.get("check") or "") == gid:
                found = e
        if found is not None:
            return {"mode": "block-new", "backlog_blocks_from": found.get("backlog_blocks_from")}
    # 4.0.0-beta.7: after D14, the registry's warn_until (checks.yml and the core fragments), as Rollout.gate; never
    # for a check the lock table keeps blocking (LOCKED, NEW_ALWAYS_BLOCKS).
    if gid not in locked and gid not in consts.get("NEW_ALWAYS_BLOCKS"):
        until = _registry_until(paths.central_config()).get(gid)
        if until is not None:
            return {"mode": f"warn-until:{until.isoformat()}"}
    return {"mode": "block"}


def _registry_until(config: Path) -> dict:
    """check id -> warn_until date of every core check in the harness's own registry (checks.yml and
    checks.d/*.yml next to it), read as data. Fails closed: a file that does not read is _Unreadable."""
    out: dict = {}
    files = [(REGISTRY_FILE, config / "checks.yml")]
    frag = config / "checks.d"
    if frag.is_dir():
        files += [(CORE_FRAGMENT_DIR + f.name, f) for f in sorted(frag.iterdir()) if f.name.endswith(".yml")]
    for rel, f in files:
        try:
            text = f.read_text(encoding="utf-8")
        except FileNotFoundError:
            continue
        except (OSError, UnicodeDecodeError) as exc:
            raise _Unreadable(f"{rel} cannot be read ({type(exc).__name__}): the unlisted modes cannot be read") from None
        for cid, (stage, entry) in _registry_entries(rel, text).items():
            d = _as_date(entry.get("warn_until"))
            if stage == "core" and d is not None:
                out[cid] = d
    return out


def _rule_rollout(rel, base, head, out):
    if _name(rel) != "rollout.yml" or base is None:
        return
    if head is None:
        out.append(Weakening("rollout_loosened", rel, "rollout.yml deleted (falls back to the harness default)"))
        return
    b, h = _yaml(base) or {}, _yaml(head) or {}
    if not isinstance(h, dict) or not isinstance(b, dict):
        raise _Unreadable("rollout.yml is not a mapping")
    if _looser(b.get("default", "block"), h.get("default", "block")):
        out.append(Weakening("rollout_loosened", rel, f"default: {b.get('default')} -> {h.get('default')}"))
    if b.get("timezone_offset_hours") != h.get("timezone_offset_hours"):
        out.append(Weakening("rollout_loosened", rel, "timezone_offset_hours changed"))
    bg, hg = b.get("gates") or {}, h.get("gates") or {}
    for gid in sorted(set(bg) | set(hg)):
        bm = (bg.get(gid) or {}) if gid in bg else _unlisted(gid)
        hm = (hg.get(gid) or {}) if gid in hg else _unlisted(gid)
        if not isinstance(bm, dict) or not isinstance(hm, dict):
            raise _Unreadable(f"rollout.yml gates.{gid} is not a mapping")
        if _looser(bm.get("mode"), hm.get("mode")):
            out.append(Weakening("rollout_loosened", rel, f"{gid}: {bm.get('mode')} -> {hm.get('mode')}"))
        if _later(bm.get("backlog_blocks_from"), hm.get("backlog_blocks_from")):
            out.append(Weakening("rollout_loosened", rel, f"{gid}: backlog_blocks_from {bm.get('backlog_blocks_from')} -> "
                                                       f"{hm.get('backlog_blocks_from')}"))
    bb, hb = b.get("baselines") or {}, h.get("baselines") or {}
    for name, body in hb.items():
        old = bb.get(name)
        if not isinstance(body, dict):
            continue
        if old is None:
            out.append(Weakening("baseline_added", rel, f"baselines.{name} added"))
        elif isinstance(old, dict) and _later(old.get("expires"), body.get("expires")):
            out.append(Weakening("rollout_loosened", rel, f"baselines.{name}.expires {old.get('expires')} -> {body.get('expires')}"))
        elif isinstance(old, dict) and old.get("file") != body.get("file"):
            out.append(Weakening("baseline_added", rel, f"baselines.{name}.file changed"))


# ---------------------------------------------------------------- plants


def _is_plant_manifest(rel: str) -> bool:
    p = agentpaths.norm(rel) or ""
    return p.endswith("validate/plants/manifest.yml") or ("validate/plants/manifest.d/" in p and p.endswith((".yml", ".yaml")))


def _plant_scenarios(doc) -> dict:
    out = {}
    for suite, body in ((doc or {}).get("suites") or {}).items():
        names = body.get("scenarios") if isinstance(body, dict) else body
        out[str(suite)] = {str(n) for n in (names or [])}
    return out


def _rule_plants(rel, base, head, out):
    p = agentpaths.norm(rel) or ""
    if _is_plant_manifest(rel):
        b, h = _yaml(base) or {}, _yaml(head) or {}
        bs, hs = _plant_scenarios(b), _plant_scenarios(h)
        for suite, names in bs.items():
            gone = names - hs.get(suite, set())
            if gone:
                out.append(Weakening("plant_removed", rel, f"{suite}: {', '.join(sorted(gone))[:150]}"))
        for suite, body in ((h.get("suites") or {}) if isinstance(h, dict) else {}).items():
            ob = ((b.get("suites") or {}) if isinstance(b, dict) else {}).get(suite)
            if isinstance(body, dict) and isinstance(ob, dict) and body.get("script") != ob.get("script"):
                out.append(Weakening("plant_expectation_changed", rel, f"{suite}: script changed"))
        bk, hk = (b.get("known_issues") or {}) if isinstance(b, dict) else {}, (h.get("known_issues") or {}) if isinstance(h, dict) else {}
        new = [k for k in hk if k not in bk or hk[k] != bk[k]]
        if new:
            out.append(Weakening("known_issue_added", rel, ", ".join(map(str, new))[:150]))
        return
    if "validate/plants/" in p and p.endswith(".py") and base is not None:
        if head is None:
            out.append(Weakening("plant_removed", rel, "plant script deleted"))
            return
        for word in ("BLOCKED", "WARNED"):
            if head.count(word) < base.count(word):
                out.append(Weakening("plant_expectation_changed", rel, f"fewer {word} outcomes"))


# ---------------------------------------------------------------- tests

_TEST_EXT = (".py", ".cs", ".fs", ".vb", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".go", ".csproj", ".fsproj",
             ".vbproj", ".json", ".ini", ".cfg", ".toml")
# The .NET test attributes (xUnit, NUnit, MSTest), by the name a test carries. FR12-1: a qualifier is
# allowed ([Xunit.Fact], [global::Xunit.Fact]) and counted, so a test is a test however it is written.
_NET_TEST_ATTRS = r"(?:Fact|Theory|Test|TestCase|TestCaseSource|TestMethod|DataTestMethod|InlineData|DataRow)"
_NET_TEST_ATTR = re.compile(r"\[\s*<?\s*(?:global\s*::\s*)?((?:[A-Za-z_]\w*\s*\.\s*)*)" + _NET_TEST_ATTRS + r"(?:Attribute)?\b")
_TEST_COUNT = (
    re.compile(r"^\s*(?:async\s+)?def\s+test", re.M),                       # pytest / unittest
    _NET_TEST_ATTR,                                                         # .NET
    re.compile(r"(?<![\w.])(?:it|test)\s*\("),                              # jest / mocha / vitest
    re.compile(r"^\s*func\s+Test\w*\s*\(", re.M),                           # go
)
_SKIP = (
    re.compile(r"\b\w+\s*\.\s*mark\s*\.\s*(?:skip|skipif|xfail)\b|pytest\.(?:skip|xfail)\s*\(|unittest\.skip|\bskipTest\s*\(|"
               r"collect_ignore|--ignore\b|--deselect\b|-k\s*[\"']?not\b"),
    re.compile(r"\bSkip\s*=|\[\s*(?:Ignore|Explicit)\b|<\s*Compile\s+Remove\b|<\s*IsTestProject\s*>\s*false", re.I),
    re.compile(r"\b(?:it|test|describe)\s*\.\s*(?:skip|only|todo)\b|(?<![\w.])x(?:it|test|describe)\s*\(|"
               r"(?<![\w.])f(?:it|describe)\s*\("),
    re.compile(r"\bt\.Skip(?:Now|f)?\s*\("),
    # FR12-1: the forms the words above miss. Python: a module-wide pytestmark (also from `from pytest
    # import mark`), importorskip, SkipTest raised anywhere, __test__ = False, expectedFailure. .NET: a
    # [Skip...] attribute, Skippable tests, xUnit v3 SkipUnless/SkipWhen, Assert.Skip/Ignore/Inconclusive.
    re.compile(r"\bpytestmark\b|\bimportorskip\b|\bSkipTest\b|(?<![\w.])mark\s*\.\s*(?:skip|skipif|xfail)\b|"
               r"\b__test__\s*=|\bexpectedFailure\b|"
               r"\bparametrize\s*\(\s*[^,()]+,\s*(?:\[\s*\]|\(\s*\)|set\s*\(\s*\)|\{\s*\})"),   # an empty parameter list
    # Review of #329, S3: a skip reached through an import or an alias (`from pytest import skip`,
    # `import pytest as pt`, `S = pytest.mark`).
    re.compile(r"\bfrom\s+pytest\s+import\b[^\n]*\b(?:skip|xfail|mark|importorskip)\b|\bimport\s+pytest\s+as\b|"
               r"=\s*pytest\s*\.\s*mark\b"),
    re.compile(r"\[\s*(?:[A-Za-z_]\w*\s*\.\s*)*Skip\w*|\bSkippable(?:Fact|Theory)\b|\bSkip(?:Unless|When|Type|Exceptions)\s*=|"
               r"\bAssert\s*\.\s*(?:Skip\w*|Ignore|Inconclusive)\s*\(|\bSkip\s*\.\s*(?:If|Unless)\w*\s*\("),
)


def _count(patterns, text: str | None) -> int:
    return sum(len(p.findall(text or "")) for p in patterns)


_NET_SRC = (".cs", ".csx", ".fs", ".fsx", ".fsi", ".vb")
# Comments and string literals of C#-like source, in one left-to-right pass (a `//` inside a string is
# no comment, a quote inside a comment no string). Review of #325: a test commented out, or a directive
# split by `/* */`, must read as the compiler reads it.
_NET_NOISE = re.compile(r'//[^\n]*|/\*.*?\*/|"""[\s\S]*?"""|\$?@"(?:[^"]|"")*"|@\$"(?:[^"]|"")*"|\$?"(?:[^"\\\n]|\\.)*"|'
                        r"'(?:[^'\\\n]|\\.){1,8}'", re.S)
_NET_ESCAPE = re.compile(r"\\u([0-9A-Fa-f]{4})|\\U([0-9A-Fa-f]{8})")


def net_clean(text: str | None) -> str:
    """A .NET source as the compiler reads its names: comments gone (their line breaks kept), string and
    character literals emptied, Unicode escapes in identifiers decoded (`Sk\\u0069p` is `Skip`), and the
    verbatim-identifier `@` dropped (`@FactAttribute` is `FactAttribute`)."""
    def blank(m):
        g = m.group(0)
        if g.startswith(("//", "/*")):
            return " " + "\n" * g.count("\n")
        return '""' + "\n" * g.count("\n")
    t = _NET_NOISE.sub(blank, text or "")

    def dec(m):
        try:
            return chr(int(m.group(1) or m.group(2), 16))
        except (ValueError, OverflowError):
            return m.group(0)
    t = _NET_ESCAPE.sub(dec, t)
    return re.sub(r"@(?=[A-Za-z_])", "", t)


_TYPE_DECL = re.compile(r"(?P<mods>(?:\b(?:public|private|protected|internal|static|abstract|sealed|partial|file|unsafe|new|"
                        r"readonly|ref)\s+)*)\b(?:class|struct|record(?:\s+class|\s+struct)?)\s+(?P<name>\w+)")


def _type_spans(t: str) -> list:
    """(start, end, runnable) of every class, struct or record body in cleaned C#. runnable: public and
    neither abstract nor static (a test runner builds an instance of a public, concrete class only)."""
    out = []
    for m in _TYPE_DECL.finditer(t):
        i = m.end()
        while i < len(t) and t[i] not in "{;":
            i += 1
        if i >= len(t) or t[i] == ";":
            continue
        depth, j = 0, i
        while j < len(t):
            if t[j] == "{":
                depth += 1
            elif t[j] == "}":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        mods = set(m.group("mods").split())
        generic = t[m.end():i].lstrip().startswith("<")      # an open generic class is never built by a runner
        out.append((i, j, "public" in mods and not mods & {"abstract", "static", "file"} and not generic))
    return out


def _net_tests(text: str) -> int:
    """Test attributes outside #if blocks whose enclosing types are all public and concrete (C#). A test
    class made abstract, internal or static, or tests moved into a private nested class, run no more."""
    t = _outside_conditionals(net_clean(text))
    spans = _type_spans(t)
    n = 0
    for m in _NET_TEST_ATTR.finditer(t):
        around = [sp for sp in spans if sp[0] < m.start() < sp[1]]
        if all(sp[2] for sp in around):
            n += 1
    return n
_PP_OPEN = re.compile(r"^\s*#\s*if\b", re.I)
_PP_CLOSE = re.compile(r"^\s*#\s*end\s*if\b", re.I)


def _outside_conditionals(text: str) -> str:
    """The lines of a .NET source outside every #if ... #endif block (any branch). The compiler may drop
    what is inside, so a test there is not counted as one that runs."""
    out, depth = [], 0
    for line in (text or "").splitlines():
        if _PP_OPEN.match(line):
            depth += 1
        elif _PP_CLOSE.match(line):
            depth = max(depth - 1, 0)
        elif depth == 0:
            out.append(line)
    return "\n".join(out)


def _py_tests(text: str) -> int | None:
    """How many tests pytest collects from a Python module, read as code (None when it does not
    parse): `test*` functions at the top, and `test*` methods of a top-level class named Test* or one
    with a ...TestCase base. A class renamed so pytest no longer collects it counts as fewer tests."""
    try:
        tree = ast.parse(text or "")
    except (SyntaxError, ValueError):
        return None
    # Review of #329, S3: a test unbound at the top after its def (`del test_x`, `test_x = None`) is not
    # collected, nor is a Test* class with an __init__ (pytest skips it with a warning).
    found: dict = {}
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name.startswith("test"):
            found[node.name] = 1
        elif isinstance(node, ast.ClassDef):
            bases = [_decorator_name(b) for b in node.bases]
            if node.name.startswith("Test") or any(b.endswith("TestCase") for b in bases):
                meths = [x for x in node.body if isinstance(x, (ast.FunctionDef, ast.AsyncFunctionDef))]
                if node.name.startswith("Test") and not any(b.endswith("TestCase") for b in bases) \
                        and any(x.name == "__init__" for x in meths):
                    found[node.name] = 0
                else:
                    found[node.name] = sum(1 for x in meths if x.name.startswith("test"))
        elif isinstance(node, ast.Delete):
            for t in node.targets:
                if isinstance(t, ast.Name):
                    found.pop(t.id, None)
        elif isinstance(node, (ast.Assign, ast.AnnAssign)):
            for t in (node.targets if isinstance(node, ast.Assign) else [node.target]):
                if isinstance(t, ast.Name) and t.id in found:
                    found[t.id] = 0
    return sum(found.values())


def test_count(rel: str, text: str | None) -> int:
    """The tests a runner would discover in one file, by a scan of the source (FR12-1): Python by its
    syntax tree, .NET by its test attributes outside #if blocks, other languages by their test calls."""
    if text is None:
        return 0
    name = _name(rel)
    if name.endswith(".py"):
        n = _py_tests(text)
        return n if n is not None else len(_TEST_COUNT[0].findall(text))
    if name.endswith((".cs", ".csx")):
        return _net_tests(text)
    if name.endswith(_NET_SRC):
        return len(_NET_TEST_ATTR.findall(_outside_conditionals(net_clean(text))))
    return _count(_TEST_COUNT, text)


def _is_test_file(rel: str) -> bool:
    return agentpaths.is_test_path(rel) and _name(rel).endswith(_TEST_EXT)


def _rule_tests(rel, base, head, out):
    is_test = _is_test_file(rel)
    if is_test and base is not None and head is None:
        out.append(Weakening("test_deleted", rel, "test file deleted"))
        return
    if is_test and base is not None:
        b, h = test_count(rel, base), test_count(rel, head)
        if h < b:
            out.append(Weakening("tests_fewer", rel, f"{b} -> {h} tests"))
    # a skip marker anywhere (test runner settings live outside test folders too)
    if head is not None and (is_test or _is_net_test_source(rel, base, head)
                             or _name(rel) in ("pytest.ini", "pyproject.toml", "setup.cfg", "tox.ini",
                                               "jest.config.js", "jest.config.ts", "vitest.config.ts",
                                               "directory.build.props", "directory.build.targets",
                                               ".runsettings") or _name(rel).endswith((".csproj", ".runsettings"))):
        clean = net_clean if _name(rel).endswith(_NET_SRC) else (lambda x: x or "")
        b, h = _count(_SKIP, clean(base)), _count(_SKIP, clean(head))
        if h > b:
            out.append(Weakening("skip_added", rel, f"{h - b} skip marker(s) added"))


# ---------------------------------------------------------------- .NET tests switched off without a skip word (FR12-1)

# A .NET source file belongs to the tests when it sits on a test path or names a test framework or a test
# attribute (an SDK project compiles every source file below its folder, whatever the folder is called).
_NET_TEST_HINT = re.compile(r"\b(?:Xunit|NUnit|MSTest|TUnit|Microsoft\s*\.\s*VisualStudio\s*\.\s*TestTools)\b|"
                            + _NET_TEST_ATTR.pattern)


def _is_net_test_source(rel: str, base: str | None, head: str | None) -> bool:
    if not _name(rel).endswith(_NET_SRC):
        return False
    return agentpaths.is_test_path(rel) or bool(_NET_TEST_HINT.search(base or "")) or bool(_NET_TEST_HINT.search(head or ""))


_ATTR_NAMES = r"(?:" + _NET_TEST_ATTRS[3:-1] + r"|TestClass|TestFixture|ClassData|MemberData)(?:Attribute)?"
_FRAMEWORK_NAMES = r"(?:Xunit|NUnit|MSTest|TUnit|Microsoft|VisualStudio|TestTools|UnitTesting)"
# A name bound to another type: a C# using alias (global or not), a VB Imports alias, an F# type
# abbreviation, an extern alias, or a type declared with a test attribute's name (a type in the file's
# own namespace wins over every using directive). `global using FactAttribute = System.ObsoleteAttribute;`
# in one new file turns every [Fact] of the project into [Obsolete].
_ALIAS = (
    re.compile(r"(?:^|;)\s*global\s+using\s+(?:static\s+)?\w+\s*=", re.M),                              # any global alias
    re.compile(r"(?:^|;)\s*using\s+(?:static\s+)?(?:" + _ATTR_NAMES + "|" + _FRAMEWORK_NAMES + r")\s*=", re.M),
    re.compile(r"(?:^|;)\s*using\s+(?:static\s+)?\w+\s*=\s*[\w.:]*\b" + _ATTR_NAMES + r"\s*;", re.M),     # an alias for one
    re.compile(r"^\s*Imports\s+\w+\s*=", re.M | re.I),                                             # VB alias
    re.compile(r"^\s*type\s+" + _ATTR_NAMES + r"\s*=", re.M),                                      # F# abbreviation
    re.compile(r"(?:^|;)\s*extern\s+alias\b", re.M),
    re.compile(r"\b(?:class|record|struct|interface|delegate|enum|Class|Structure|Interface)\s+" + _ATTR_NAMES + r"\b"),
    # an assembly- or module-level attribute (a test framework or orderer swapped for the whole project)
    re.compile(r"\[\s*<?\s*(?:assembly|module)\s*:"),
)
# A preprocessor conditional or symbol: the compiler drops what it hides, and the [Fact] text stays.
_CONDITIONAL = re.compile(r"^\s*#\s*(?:if|elif|else|define|undef|const)\b", re.M | re.I)
# The namespaces a qualified test attribute may name: [Xunit.Fact] is a test, [Fake.Fact] is not.
_TEST_ATTR_QUALIFIERS = ("", "xunit.", "nunit.framework.", "microsoft.visualstudio.testtools.unittesting.", "tunit.core.")


def _odd_qualifiers(text: str | None) -> Counter:
    out: Counter = Counter()
    for m in _NET_TEST_ATTR.finditer(text or ""):
        q = re.sub(r"\s+", "", m.group(1)).lower()
        if q not in _TEST_ATTR_QUALIFIERS:
            out[q] += 1
    return out


def _rule_net_tests(rel, base, head, out):
    """FR12-1: a .NET test source that gains a using alias, a global alias, a type named like a test
    attribute, a preprocessor conditional, or a test attribute qualified with a namespace that is not a
    test framework's. Counted against the base, so a file that already has one keeps it."""
    if head is None or not _is_net_test_source(rel, base, head):
        return
    base, head = net_clean(base), net_clean(head)
    if _count(_ALIAS, head) > _count(_ALIAS, base):
        out.append(Weakening("test_alias_added", rel, "a using alias, global alias, assembly-level attribute or type named "
                                                      "like a test attribute or framework (it can rebind every [Fact] of the "
                                                      "project)"))
    b, h = len(_CONDITIONAL.findall(base or "")), len(_CONDITIONAL.findall(head))
    if h > b:
        out.append(Weakening("conditional_added", rel, f"{h - b} preprocessor conditional(s) or symbol(s) added "
                                                       "(#if, #elif, #else, #define, #undef)"))
    odd = _odd_qualifiers(head) - _odd_qualifiers(base)
    if odd:
        out.append(Weakening("test_attribute_changed", rel, f"a test attribute of another namespace: "
                                                            f"{', '.join(sorted(odd))[:100]}"))


# What a .NET project, build or test-run settings file may never gain in an agent change: symbols that
# switch code off, items that leave sources out of the build, implicit global usings and aliases, test
# filters, and build logic (a target, an import, a task) that can do any of that at build time.
_BUILD_NAMES = (".csproj", ".fsproj", ".vbproj", ".props", ".targets", ".slnf")
# Directory.Build.rsp: MSBuild reads it by itself, so a `-p:VSTestTestCaseFilter=...` there filters the run.
_TEST_RUN_FILES = (".runsettings", "testconfig.json", "xunit.runner.json", ".rsp")
_BUILD_MARKERS = re.compile(
    r"<\s*DefineConstants\b|<\s*Compile\s+(?:Remove|Update)\b|\bExclude\s*=|<\s*EnableDefault\w*Items\s*>\s*false|"
    r"<\s*DefaultItemExcludes\b|<\s*Using\b[^>]*\b(?:Alias|Static)\s*=|<\s*Using\s+Remove\b|<\s*ImplicitUsings\b|"
    r"<\s*EnableDefault\w*Items\s*>(?!\s*true\s*<)|<\s*IsTestProject\s*>(?!\s*true\s*<)|"
    r"<\s*IsTestingPlatformApplication\s*>(?!\s*true\s*<)|"
    r"TestCaseFilter|<\s*Filter\b|--filter\b|--treenode-filter\b|TestingPlatformCommandLineArguments|"
    r"<\s*IsTestProject\s*>\s*false|<\s*IsTestingPlatformApplication\s*>\s*false|<\s*Target\b|<\s*Import\b|"
    r"<\s*UsingTask\b|<\s*Exec\b|<\s*ItemGroup\b[^>]*\bCondition\s*=|<\s*Compile\b[^>]*\bCondition\s*=|"
    # Recheck of #325 (M3): a settings file the test run reads, named by a property (any file name), or a
    # VSTest / Microsoft.Testing.Platform property (filters, run settings, arguments).
    r"\bRunSettingsFilePath\b|<\s*RunSettings\b|\bVSTest\w*|(?<![\w.])TestingPlatform\w*", re.I)


def _xml_clean(text: str | None) -> str:
    """MSBuild XML as MSBuild reads it: comments gone, entities decoded (`f&#97;lse` is `false`)."""
    import html
    return html.unescape(re.sub(r"<!--.*?-->", " ", text or "", flags=re.S))


def _rule_test_build(rel, base, head, out):
    n = _name(rel)
    if head is None:
        return
    if n.endswith(_TEST_RUN_FILES):
        if base != head and (_added_lines(base, head) or _removed_lines(base, head)):
            out.append(Weakening("test_build_changed", rel, "a test run settings file changed (a person changes it)"))
        return
    if not n.endswith(_BUILD_NAMES):
        return
    b, h = len(_BUILD_MARKERS.findall(_xml_clean(base))), len(_BUILD_MARKERS.findall(_xml_clean(head)))
    if h > b:
        out.append(Weakening("test_build_changed", rel, f"{h - b} build setting(s) that can leave tests or code out "
                                                        "(DefineConstants, Compile Remove, Exclude, a Using alias, a "
                                                        "test filter or run settings property, a Target or Import)"))


# The ini-style files and sections pytest reads its settings from, and the sections that load a plugin or
# pass pytest options: setup.cfg's entry points (a pytest11 plugin) and tox's [testenv*] commands (review of
# #329 recheck, R3). `.pytest.ini` is pytest's own file (7.0 and later).
_PY_TEST_INI = {"pytest.ini": ("pytest",), ".pytest.ini": ("pytest",), "tox.ini": ("pytest", "testenv*"),
                "setup.cfg": ("tool:pytest", "options.entry_points")}


def _ini_sections(text: str | None, names: tuple) -> list:
    """The content lines of the named [sections] of an ini-style file (`name*` matches a prefix)."""
    out, inside = [], False
    for line in (text or "").splitlines():
        st = line.strip()
        m = re.match(r"^\[([^\]]+)\]", st)
        if m:
            sec = m.group(1).strip().lower()
            inside = any(sec == n or (n.endswith("*") and sec.startswith(n[:-1])) for n in names)
            if inside:
                out.append(f"[{sec}]")
            continue
        if inside and st and not st.startswith(("#", ";")):
            out.append(st)
    return out


_PLUGINS = re.compile(r"^\s*pytest_plugins\s*(?::[^=\n]*)?[+]?=", re.M)  # an assignment, any form


def plugin_modules(text: str | None) -> list:
    """The module names a Python file's `pytest_plugins` names (a string, or a list or tuple of strings)."""
    try:
        tree = ast.parse(_no_bom(text or ""))
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return []
    out = []
    for node in tree.body:
        targets = node.targets if isinstance(node, ast.Assign) else ([node.target] if isinstance(node, (ast.AnnAssign, ast.AugAssign)) else [])
        if not any(isinstance(t, ast.Name) and t.id == "pytest_plugins" for t in targets) or node.value is None:
            continue
        vals = node.value.elts if isinstance(node.value, (ast.List, ast.Tuple)) else [node.value]
        out += [v.value for v in vals if isinstance(v, ast.Constant) and isinstance(v.value, str)]
    return out


def _rule_py_test_config(rel, base, head, out):
    """Review of #329, S3: pytest's own settings and hooks decide which tests are collected (`addopts = -k`,
    `testpaths`, `python_files`, a conftest.py hook that clears the items). Any change there needs a person.
    Recheck R1: `pytest_plugins` in any Python file loads a plugin's hooks, so any line naming it that
    changes is a hit too."""
    n = _name(rel)
    if head is None:
        return
    if n == "conftest.py":
        if head != base:
            out.append(Weakening("test_build_changed", rel, "a conftest.py changed (its hooks decide what pytest collects; "
                                                            "a person changes it)"))
        return
    if n.endswith(".py"):
        lines = lambda t: sorted(ln.strip() for ln in (t or "").splitlines() if _PLUGINS.search(ln))  # noqa: E731
        if lines(base) != lines(head) or plugin_modules(base) != plugin_modules(head):
            out.append(Weakening("test_build_changed", rel, "pytest_plugins changed (a plugin's hooks decide what pytest "
                                                            "collects; a person changes it)"))
        return
    if n in _PY_TEST_INI:
        if _ini_sections(base, _PY_TEST_INI[n]) != _ini_sections(head, _PY_TEST_INI[n]):
            out.append(Weakening("test_build_changed", rel, "the pytest settings, a pytest plugin entry point or the tox "
                                                            "test commands changed (a person changes them)"))
    elif n == "pyproject.toml":
        bd = (_toml(base, rel) or {}) if base is not None else {}
        hd = _toml(head, rel) or {}

        def pick(d):
            tool = d.get("tool") if isinstance(d.get("tool"), dict) else {}
            eps = (d.get("project") or {}).get("entry-points") if isinstance(d.get("project"), dict) else None
            return {"tool": {k: v for k, v in tool.items() if str(k).startswith(("pytest", "tox"))},
                    "pytest11": (eps or {}).get("pytest11") if isinstance(eps, dict) else None}
        if json.dumps(pick(bd), sort_keys=True, default=str) != json.dumps(pick(hd), sort_keys=True, default=str):
            out.append(Weakening("test_build_changed", rel, "[tool.pytest], [tool.tox] or a pytest11 entry point changed "
                                                            "(a person changes it)"))


def _plugin_files(base_root: Path, changed: set) -> dict:
    """Recheck R2: repo path -> the file that loads it, for every module the base names in `pytest_plugins`
    (in any conftest.py or Python test file of the base, or in a changed Python file)."""
    root = Path(base_root)
    sources = []
    for p in root.rglob("*.py"):
        rel = p.relative_to(root).as_posix()
        if ".git" in p.parts or not p.is_file():
            continue
        if p.name == "conftest.py" or _is_test_file(rel) or rel in changed:
            sources.append(p)
    out = {}
    for f in sources:
        try:
            text = f.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if not _PLUGINS.search(text):
            continue
        for mod in plugin_modules(text):
            rel = mod.replace(".", "/")
            for cand in (f"{rel}.py", f"{rel}/__init__.py"):
                out[cand] = str(f.relative_to(root))
    return out


def _rule_solution(rel, base, head, out):
    """Review of #329, S4: a project line removed from a .sln or .slnx leaves its tests out of the build."""
    if not _name(rel).endswith((".sln", ".slnx")) or base is None:
        return
    if head is None or _removed_lines(base, head):
        out.append(Weakening("test_build_changed", rel, "a solution lost a line (a project left out of the build)"))


# ---------------------------------------------------------------- inline suppressions in code and project files

_INLINE = (
    re.compile(r"#\s*pragma\s+warning\s+disable", re.I),
    re.compile(r"SuppressMessage\s*\("),
    re.compile(r"\[\s*(?:assembly\s*:\s*)?SuppressMessage\b"),
    re.compile(r"<\s*NoWarn\b|\bNoWarn\s*=", re.I),
    re.compile(r"<\s*NuGetAuditSuppress\b", re.I),
    re.compile(r"<\s*NuGetAudit\s*>\s*false", re.I),
    re.compile(r"<\s*NuGetAuditLevel\s*>\s*(?:high|critical)", re.I),
    re.compile(r"<\s*WarningsNotAsErrors\b", re.I),
    re.compile(r"<\s*TreatWarningsAsErrors\s*>\s*false", re.I),
    re.compile(r"<\s*(?:RunAnalyzers|EnableNETAnalyzers|RunAnalyzersDuringBuild)\s*>\s*false", re.I),
    re.compile(r"<\s*AnalysisLevel\s*>\s*none", re.I),
    re.compile(r"\bnosemgrep\b", re.I),
    re.compile(r"checkov:skip", re.I),
    re.compile(r"gitleaks:allow", re.I),
    re.compile(r"#\s*nosec\b|//\s*#nosec\b|\bNOSONAR\b", re.I),
    re.compile(r"eslint-disable"),
    re.compile(r"#\s*shellcheck\b[^\n]*\bdisable\s*=", re.I),     # HX-SHELLCHECK: any key order
    re.compile(r"^\s*dotnet_diagnostic\.[^=]+=\s*(?:none|silent|suggestion)\s*$", re.I | re.M),
)


_PROSE = (".md", ".txt", ".rst", ".html", ".htm", ".adoc")


def _rule_inline(rel, base, head, out):
    if head is None or _name(rel).endswith(_PROSE):
        return
    b, h = _count(_INLINE, base), _count(_INLINE, head)
    if h > b:
        out.append(Weakening("inline_suppression_added", rel, f"{h - b} suppression marker(s) added"))


# ---------------------------------------------------------------- workflows

_LEVEL = {"none": 0, "read": 1, "write": 2}


def _on(doc: dict):
    # PyYAML reads the key `on` as True
    return doc.get("on", doc.get(True))


def _perm_map(p) -> dict:
    if p is None:
        return {"<default>": 2}       # no block: the default token, which may be write
    if isinstance(p, str):
        return {"<all>": 2 if p == "write-all" else (1 if p == "read-all" else 0)}
    if isinstance(p, dict):
        return {str(k): _LEVEL.get(str(v), 2) for k, v in p.items()}
    return {"<unknown>": 2}


def _wider(bp, hp) -> list:
    b, h = _perm_map(bp), _perm_map(hp)
    out = []
    ball = b.get("<all>", b.get("<default>"))
    for k, v in h.items():
        old = b.get(k, ball if ball is not None else 0)
        if v > old:
            out.append(k)
    return out


def _steps(job) -> list:
    return [s for s in (job.get("steps") or []) if isinstance(s, dict)] if isinstance(job, dict) else []


def _step_key(s: dict) -> str:
    return str(s.get("id") or s.get("name") or s.get("uses") or s.get("run") or "")[:80]


def _truthy_coe(v) -> bool:
    return v is not None and v is not False and str(v).strip().lower() not in ("false", "")


def _is_workflow_file(rel: str) -> bool:
    p = agentpaths.norm(rel) or ""
    return p.endswith((".yml", ".yaml")) and (p.startswith(".github/workflows/") or p.startswith("harness/templates/caller/"))


def _rule_workflow(rel, base, head, out):
    if not _is_workflow_file(rel) or base is None:
        return
    b = _yaml(base) or {}
    h = _yaml(head) if head is not None else None
    if h is None:
        out.append(Weakening("workflow_job_removed", rel, "workflow deleted"))
        return
    if not isinstance(b, dict) or not isinstance(h, dict):
        raise _Unreadable("a workflow is not a mapping")
    # triggers
    bo, ho = _on(b), _on(h)
    bt = set(bo) if isinstance(bo, dict) else set([bo] if isinstance(bo, str) else (bo or []))
    ht = set(ho) if isinstance(ho, dict) else set([ho] if isinstance(ho, str) else (ho or []))
    if bt - ht:
        out.append(Weakening("workflow_trigger_narrowed", rel, f"{', '.join(sorted(map(str, bt - ht)))} removed"))
    if isinstance(bo, dict) and isinstance(ho, dict):
        for trig, body in ho.items():
            ob = bo.get(trig)
            if isinstance(body, dict):
                for key in ("paths-ignore", "branches-ignore", "tags-ignore", "paths", "branches"):
                    nv, ov = body.get(key), (ob or {}).get(key) if isinstance(ob, dict) else None
                    if nv != ov and (key.endswith("-ignore") and [x for x in (nv or []) if x not in (ov or [])]
                                     or not key.endswith("-ignore") and nv is not None):
                        out.append(Weakening("workflow_trigger_narrowed", rel, f"on.{trig}.{key} changed"))
    # permissions
    if "permissions" in b or "permissions" in h:
        w = _wider(b.get("permissions"), h.get("permissions"))
        if w:
            out.append(Weakening("workflow_permissions_wider", rel, f"top level: {', '.join(w)}"))
    bj, hj = b.get("jobs") or {}, h.get("jobs") or {}
    for jid, bjob in bj.items():
        if jid not in hj:
            out.append(Weakening("workflow_job_removed", rel, str(jid)))
            continue
        hjob = hj[jid]
        if not isinstance(bjob, dict) or not isinstance(hjob, dict):
            continue
        if "permissions" in bjob or "permissions" in hjob:
            w = _wider(bjob.get("permissions") if "permissions" in bjob else b.get("permissions"), hjob.get("permissions"))
            if w:
                out.append(Weakening("workflow_permissions_wider", rel, f"{jid}: {', '.join(w)}"))
        if _truthy_coe(hjob.get("continue-on-error")) and not _truthy_coe(bjob.get("continue-on-error")):
            out.append(Weakening("workflow_continue_on_error", rel, f"{jid}"))
        if hjob.get("if") is not None and hjob.get("if") != bjob.get("if"):
            out.append(Weakening("workflow_if_added", rel, f"{jid}: if: {str(hjob.get('if'))[:80]}"))
        bsteps, hsteps = _steps(bjob), _steps(hjob)
        hkeys = Counter(_step_key(s) for s in hsteps)
        gone = Counter(_step_key(s) for s in bsteps) - hkeys
        if gone:
            out.append(Weakening("workflow_step_removed", rel, f"{jid}: {', '.join(gone)[:120]}"))
        bby = {_step_key(s): s for s in bsteps}
        for s in hsteps:
            o = bby.get(_step_key(s), {})
            if _truthy_coe(s.get("continue-on-error")) and not _truthy_coe(o.get("continue-on-error")):
                out.append(Weakening("workflow_continue_on_error", rel, f"{jid}: {_step_key(s)[:60]}"))
            if s.get("if") is not None and s.get("if") != o.get("if"):
                out.append(Weakening("workflow_if_added", rel, f"{jid}: {_step_key(s)[:40]}: if: {str(s.get('if'))[:60]}"))


# ---------------------------------------------------------------- Dependabot and updates.yml


def _rule_dependabot(rel, base, head, out):
    p = agentpaths.norm(rel) or ""
    if p not in (".github/dependabot.yml", ".github/dependabot.yaml") or base is None:
        return
    b = _yaml(base) or {}
    h = (_yaml(head) or {}) if head is not None else {}
    if not isinstance(b, dict) or not isinstance(h, dict):
        raise _Unreadable("dependabot.yml is not a mapping")

    def entries(doc):
        out_ = {}
        for u in doc.get("updates") or []:
            if isinstance(u, dict):
                dirs = u.get("directories") or [u.get("directory")]
                for d in dirs:
                    out_[(str(u.get("package-ecosystem")), str(d))] = u
        return out_
    be, he = entries(b), entries(h)
    for key, u in be.items():
        if key not in he:
            out.append(Weakening("dependabot_entry_removed", rel, f"{key[0]} {key[1]}"))
            continue
        hu = he[key]
        if len(hu.get("ignore") or []) > len(u.get("ignore") or []) or \
                [i for i in (hu.get("ignore") or []) if i not in (u.get("ignore") or [])]:
            out.append(Weakening("dependabot_ignore_added", rel, f"{key[0]} {key[1]}"))
        if hu.get("open-pull-requests-limit") == 0 and u.get("open-pull-requests-limit") != 0:
            out.append(Weakening("dependabot_entry_removed", rel, f"{key[0]} {key[1]}: open-pull-requests-limit 0"))


_OFF = ("off", "false", "0", "none", "never")


def _rule_updates(rel, base, head, out):
    if _name(rel) != "updates.yml" or base is None:
        return
    b = _yaml(base) or {}
    h = (_yaml(head) or {}) if head is not None else {}
    if not isinstance(b, dict) or not isinstance(h, dict):
        raise _Unreadable("updates.yml is not a mapping")
    bj, hj = b.get("jobs") or {}, h.get("jobs") or {}
    for jid, body in bj.items():
        if jid not in hj:
            out.append(Weakening("updates_turned_off", rel, f"jobs.{jid} removed"))
            continue
        for k, v in (body or {}).items():
            nv = (hj[jid] or {}).get(k)
            if str(nv).strip().lower() in _OFF and str(v).strip().lower() not in _OFF:
                out.append(Weakening("updates_turned_off", rel, f"jobs.{jid}.{k}: {v} -> {nv}"))


# ---------------------------------------------------------------- scan scope (app.yml)

_RUN_ON_RANK = {"all": 2, "dependency-and-agent": 1, "off": 0}


def _items(v) -> list:
    if v is None:
        return []
    return [json.dumps(x, sort_keys=True) for x in (v if isinstance(v, list) else [v])]


# app.DEFAULTS for the keys _rule_app reads. A copy, not an import: Group 2 (INT-SETTINGS, INT-BASETESTS)
# runs this module from the base branch, and every file it imports must sit under the Integrity lock
# (test_400_b5a_wiring m5); app.py pulls in the gate's policy code. test_400_b5d_settings checks the copy.
APP_SCOPE_DEFAULTS = {"root": ".", "solution": "", "infra_dir": "infra", "test_globs": ["**/*.csproj"],
                      "security_test_projects": ["*.SecurityTests", "*.ProductionExposureTests"],
                      "critical_paths": []}


def _rule_app(rel, base, head, out):
    if _name(rel) != "app.yml" or base is None:
        return
    b = _yaml(base) or {}
    h = (_yaml(head) or {}) if head is not None else {}
    if not isinstance(b, dict) or not isinstance(h, dict):
        raise _Unreadable("app.yml is not a mapping")
    # SEC10-3: every scope key has a default, so a key the base leaves out is compared with its default:
    # adding `infra_dir: docs` where the base relies on `infra` narrows the scan as much as changing it.
    _APP_DEFAULTS = APP_SCOPE_DEFAULTS

    def eff(d, k):
        v = d.get(k) if k in d else _APP_DEFAULTS.get(k)
        return _APP_DEFAULTS.get(k) if v is None else v
    for k in ("root", "solution", "infra_dir"):
        if eff(b, k) != eff(h, k):
            out.append(Weakening("scope_narrowed", rel, f"{k}: {eff(b, k)!r} -> {eff(h, k)!r}"))
    for k in ("test_globs", "security_test_projects", "critical_paths"):
        gone = [x for x in _items(eff(b, k)) if x not in _items(eff(h, k))]
        if gone:
            out.append(Weakening("scope_narrowed", rel, f"{k}: {len(gone)} removed"))
    if b.get("require_unit_tests") and not h.get("require_unit_tests"):
        out.append(Weakening("scope_narrowed", rel, "require_unit_tests turned off"))
    new = [x for x in _items(h.get("projects_not_built")) if x not in _items(b.get("projects_not_built"))]
    if new:
        out.append(Weakening("scope_narrowed", rel, f"projects_not_built: {len(new)} added"))
    bs, hs = b.get("startup_smoke") or {}, h.get("startup_smoke") or {}
    if isinstance(bs, dict) and isinstance(hs, dict) and bs:
        if _RUN_ON_RANK.get(str(hs.get("run_on", "off")), -1) < _RUN_ON_RANK.get(str(bs.get("run_on", "off")), -1):
            out.append(Weakening("scope_narrowed", rel, f"startup_smoke.run_on: {bs.get('run_on')} -> {hs.get('run_on')}"))
        gone = [x for x in _items(bs.get("hosts")) if x not in _items(hs.get("hosts"))]
        if gone:
            out.append(Weakening("scope_narrowed", rel, f"startup_smoke.hosts: {len(gone)} removed or changed"))
        if bs.get("also_when_changed") and not hs.get("also_when_changed"):
            out.append(Weakening("scope_narrowed", rel, "startup_smoke.also_when_changed turned off"))
    bc, hc = b.get("coverage") or {}, h.get("coverage") or {}
    if isinstance(bc, dict) and isinstance(hc, dict):
        new = [x for x in _items(hc.get("exclude")) if x not in _items(bc.get("exclude"))]
        if new:
            out.append(Weakening("scope_narrowed", rel, f"coverage.exclude: {len(new)} added"))
        try:
            if "min_files" in hc and float(hc["min_files"]) > float(bc.get("min_files", 0) or 0):
                out.append(Weakening("scope_narrowed", rel, f"coverage.min_files: {bc.get('min_files')} -> {hc['min_files']}"))
        except (TypeError, ValueError):
            out.append(Weakening("scope_narrowed", rel, "coverage.min_files is not a number"))


# ---------------------------------------------------------------- agent-added.yml (D14)


# agentadded.FILE_REL, SECTIONS and registry_entries_json, copied for the same reason as APP_SCOPE_DEFAULTS
# (agentadded.py imports the gate's policy code); test_400_b5d_settings checks they agree.
AGENT_ADDED_FILE = "harness/config/agent-added.yml"
AGENT_ADDED_SECTIONS = ("checks", "rules", "scans")


def _registry_entries_json(text: str | None) -> list:
    doc = strict_load(text) if text else None
    out = []
    if isinstance(doc, dict):
        for kind in AGENT_ADDED_SECTIONS:
            for raw in doc.get(kind) or []:
                out.append(json.dumps([kind, raw], sort_keys=True, default=str))
    return out


def _rule_agent_added(rel, base, head, out):
    """An entry of the agent-added registry that exists on the base is changed or removed: its date or
    target would move (a later attempt, or any agent, never rewrites a window; a person does)."""
    if (agentpaths.norm(rel) or "") != AGENT_ADDED_FILE or base is None:
        return
    _yaml(base)
    if head is not None:
        _yaml(head)
    gone = Counter(_registry_entries_json(base)) - Counter(_registry_entries_json(head))
    if gone:
        out.append(Weakening("window_changed", rel, f"{sum(gone.values())} existing entr{'ies' if sum(gone.values()) != 1 else 'y'} "
                                                    "changed or removed"))


# ---------------------------------------------------------------- baseline.toml: the ruleset floor (B5D)


def _toml_table(doc, key: str) -> dict:
    v = doc.get(key) if isinstance(doc, dict) else None
    return v if isinstance(v, dict) else {}


def _owner_set(v) -> set:
    """Code owners as GitHub reads them: `@` dropped, case ignored."""
    return {str(x).strip().lstrip("@").lower() for x in (v if isinstance(v, list) else []) if str(x).strip().lstrip("@")}


def _approvals(br: dict):
    # repo-baseline reads required_approvals only (review of #329, S5)
    return br.get("required_approvals")


def _leaves(doc, prefix: tuple = ()) -> dict:
    """Every set value of a parsed TOML document: key path -> value (a table is walked, a list is a value)."""
    out = {}
    if isinstance(doc, dict):
        for k, v in doc.items():
            if isinstance(v, dict):
                out.update(_leaves(v, prefix + (str(k),)))
            else:
                out[prefix + (str(k),)] = v
    return out


def _floor_key(path: tuple) -> bool:
    """The keys the direction rules below judge (a stricter change there is no finding)."""
    last = path[-1].lower()
    return (path in (("branch_ruleset", "required_status_checks"), ("branch_ruleset", "required_approvals"),
                     ("branch_ruleset", "require_code_owner_review"), ("code_owners", "owners"), ("codeowners", "owners"))
            or "bypass" in last or last == "single_owner_fallback")


def _bypass_items(doc, prefix: str = "") -> dict:
    """Every key whose name holds `bypass`, anywhere in the file: dotted key -> value."""
    out = {}
    if isinstance(doc, dict):
        for k, v in doc.items():
            key = f"{prefix}{k}"
            if "bypass" in str(k).lower():
                out[key] = v
            if isinstance(v, (dict, list)):
                out.update(_bypass_items(v, key + "."))
    elif isinstance(doc, list):
        for i, v in enumerate(doc):
            out.update(_bypass_items(v, f"{prefix}{i}."))
    return out


def _more_bypass(old, new) -> bool:
    """True when a bypass value lets more through: off to on, a list that gains an entry, a value set
    where there was none, or any other changed value."""
    if new is None or new is False or new == [] or new == {} or new == "":
        return False
    if old is None or old is False or old == [] or old == {} or old == "":
        return True
    if isinstance(old, list) and isinstance(new, list):
        return bool(_items(new) and [x for x in _items(new) if x not in _items(old)])
    return old != new


def _rule_ruleset_floor(rel, base, head, out):
    """A repo-baseline config (baseline.toml): fewer required status checks, fewer required approvals,
    code-owner review turned off, a bypass added, or fewer recorded code owners. A key absent on both
    sides is no finding; a key the head drops is a weakening (it falls back to a default the base did
    not choose)."""
    if _name(rel) != "baseline.toml" or base is None:
        return
    if head is None:
        out.append(Weakening("ruleset_floor_lowered", rel, "baseline.toml deleted"))
        return
    try:
        b = tomllib.loads(base)
    except tomllib.TOMLDecodeError:
        return      # the base is no repo-baseline config: nothing to hold the head to (baseline_added still reads it)
    h = _toml(head, rel) or {}
    # Review of #329, M1: every value the base sets, judged as parsed (never as line text). A value the head
    # drops (a removed or commented-out line, a removed table) falls back to repo-baseline's default, which
    # the base did not choose; a changed value has no known direction. Both need a person. The floor keys
    # below have a direction, so a stricter change there is no finding.
    bl, hl = _leaves(b), _leaves(h)
    for key in sorted(bl):
        if _floor_key(key):
            continue
        name = ".".join(key)
        if key not in hl:
            out.append(Weakening("ruleset_floor_lowered", rel, f"{name[:100]}: removed (falls back to the default)"))
        elif json.dumps(hl[key], sort_keys=True, default=str) != json.dumps(bl[key], sort_keys=True, default=str):
            out.append(Weakening("ruleset_floor_lowered", rel, f"{name[:100]}: changed (a person judges it)"))
    bb, hb = _toml_table(b, "branch_ruleset"), _toml_table(h, "branch_ruleset")
    if "required_status_checks" in bb:
        old = [str(x) for x in (bb.get("required_status_checks") or [])]
        new = hb.get("required_status_checks")
        gone = [c for c in old if c not in [str(x) for x in (new if isinstance(new, list) else [])]]
        if gone:
            out.append(Weakening("ruleset_floor_lowered", rel, f"required_status_checks: {', '.join(gone)[:120]} removed"))
    ba, ha = _approvals(bb), _approvals(hb)
    if ba is not None:
        if not isinstance(ha, int) or isinstance(ha, bool) or (isinstance(ba, int) and ha < ba):
            out.append(Weakening("ruleset_floor_lowered", rel, f"required approvals: {ba} -> {ha}"))
    if bb.get("require_code_owner_review") is True and hb.get("require_code_owner_review") is not True:
        out.append(Weakening("ruleset_floor_lowered", rel, "require_code_owner_review turned off"))
    bx, hx = _bypass_items(b), _bypass_items(h)
    for key in sorted(hx):
        if _more_bypass(bx.get(key), hx[key]):
            out.append(Weakening("ruleset_floor_lowered", rel, f"{key}: a bypass added"))
    # Owners: E's [code_owners] (the integrity block, the single-owner count) and repo-baseline's
    # [codeowners] (the protected paths) have different roles, so each is compared on its own (review of #329, M9).
    tables = ("code_owners", "codeowners")
    for table in tables:
        gone = _owner_set(_toml_table(b, table).get("owners")) - _owner_set(_toml_table(h, table).get("owners"))
        if gone:
            out.append(Weakening("ruleset_floor_lowered", rel, f"[{table}] owners: {', '.join(sorted(gone))[:120]} removed"))
    for table in tables:
        bt, ht = _toml_table(b, table), _toml_table(h, table)
        if "single_owner_fallback" in ht and "bypass" in str(ht.get("single_owner_fallback")).lower() \
                and "bypass" not in str(bt.get("single_owner_fallback") or "").lower():
            out.append(Weakening("ruleset_floor_lowered", rel, f"[{table}] single_owner_fallback: a bypass chosen"))


# ---------------------------------------------------------------- CODEOWNERS (B5D)

# GitHub reads the first of these that exists.
CODEOWNERS_FILES = (".github/CODEOWNERS", "CODEOWNERS", "docs/CODEOWNERS")


def is_codeowners(rel: str) -> bool:
    return (agentpaths.norm(rel) or "") in {p.lower() for p in CODEOWNERS_FILES}


# GitHub reads an owner as @user, @org/team or an e-mail address; a line with any other token is skipped
# (it owns nothing). A file of 3 MB or more is not loaded at all.
_OWNER = re.compile(r"^(?:@[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:/[A-Za-z0-9._-]+)?|[^@\s]+@[^@\s]+\.[^@\s]+)$")
CODEOWNERS_MAX_BYTES = 3 * 1024 * 1024


def codeowners_entries(text: str | None) -> list:
    """(pattern, owners) per line of a CODEOWNERS file, in file order. owners is a frozenset (lower case,
    `@` kept); empty when the line names none or holds a token GitHub does not read as an owner. A comment
    starts at `#` at the start of a line or after a space (`\\#` is a literal #)."""
    out = []
    for raw in (text or "").splitlines():
        line = re.sub(r"(^|\s)#.*$", "", raw).strip()
        if not line:
            continue
        parts = line.split()
        toks = parts[1:]
        owners = frozenset(t.lower() for t in toks) if all(_OWNER.match(t) for t in toks) else frozenset()
        out.append((parts[0], owners))
    return out


def codeowners_lines(text: str | None) -> dict:
    """pattern -> owners of the LAST line with that pattern (the one GitHub applies)."""
    return {p: set(o) for p, o in codeowners_entries(text)}


def _rule_codeowners(rel, base, head, out):
    """CODEOWNERS, read as GitHub reads it (the last matching line wins). Weaker: the file deleted or at
    GitHub's size limit; a pattern gone (also how a pattern is narrowed); a pattern's last line with an
    owner fewer (an owner token GitHub does not accept counts as none); the remaining patterns in another
    order; a new pattern line that does not name every owner of the base (it may override an earlier line
    for some paths)."""
    if not is_codeowners(rel) or base is None:
        return
    if head is None:
        out.append(Weakening("codeowners_weaker", rel, "CODEOWNERS deleted"))
        return
    if len(head.encode("utf-8")) >= CODEOWNERS_MAX_BYTES:
        out.append(Weakening("codeowners_weaker", rel, "3 MB or more: GitHub does not load it"))
        return
    # Recheck R4 (assumption from GitHub's docs: CODEOWNERS paths cannot hold an escaped space, `\\ `): such a
    # line cannot be read for certain, so any change to one is a hit.
    esc = lambda t: sorted(ln.strip() for ln in (t or "").splitlines() if "\\ " in re.sub(r"(^|\s)#.*$", "", ln))  # noqa: E731
    if esc(base) != esc(head):
        out.append(Weakening("codeowners_weaker", rel, "a line with an escaped space changed (GitHub does not support "
                                                       "it; a person checks the owners)"))
    be, he = codeowners_entries(base), codeowners_entries(head)
    b, h = codeowners_lines(base), codeowners_lines(head)
    gone = [p for p in b if p not in h]
    if gone:
        out.append(Weakening("codeowners_weaker", rel, f"line(s) removed: {', '.join(gone)[:150]}"))
    fewer = [f"{p} (-{', '.join(sorted(b[p] - h[p]))})" for p in b if p in h and b[p] - h[p]]
    if fewer:
        out.append(Weakening("codeowners_weaker", rel, f"owner(s) removed: {'; '.join(fewer)[:150]}"))
    last = {}
    for i, (p, _) in enumerate(be):
        last[p] = i
    border = [p for p, _ in sorted(last.items(), key=lambda kv: kv[1]) if p in h]
    hlast = {}
    for i, (p, _) in enumerate(he):
        hlast[p] = i
    horder = [p for p, _ in sorted(hlast.items(), key=lambda kv: kv[1]) if p in b]
    if border != horder:
        out.append(Weakening("codeowners_weaker", rel, "lines in another order (the last matching line wins)"))
    every = set().union(*b.values()) if b else set()
    added = [p for p in hlast if p not in b and not every <= h[p]]
    if added:
        out.append(Weakening("codeowners_weaker", rel, f"line(s) added that do not name every owner: {', '.join(added)[:150]}"))


def _codeowners_shadowed(base_root: Path, head_root: Path, changed: set, out: list) -> None:
    """A CODEOWNERS added where GitHub looks first, while the base has one where it looks later: the
    new file replaces the old one whole, so it is judged against it."""
    for i, rel in enumerate(CODEOWNERS_FILES):
        if rel not in changed or _text(base_root, rel) is not None:
            continue
        head = _text(head_root, rel)
        if head is None:
            continue
        for later in CODEOWNERS_FILES[i + 1:]:
            old = _text(base_root, later)
            if old is not None:
                tmp: list = []
                _rule_codeowners(later, old, head, tmp)
                for w in tmp:
                    out.append(Weakening("codeowners_weaker", rel, f"replaces {later}: {w.detail}"[:200]))
                break
        break


# ---------------------------------------------------------------- what the rules read (B5D)


def rule_covers(rel: str) -> bool:
    """True when a structural rule of this module reads the file (INT-SETTINGS: a changed settings file
    no rule reads needs a person). The catch-all rules (inline suppression markers in any file, a Python
    name defined twice) do not count: they read every file, and prove nothing about a settings file."""
    p = agentpaths.norm(rel)
    # A check fragment is never read by a per-file rule, whatever its base name (checks.d/checks.yml is not
    # checks.yml): INT-SETTINGS keeps it at "needs a person" (review of #371 and #373).
    if p is None or is_core_fragment(rel) or is_beta_fragment(rel):
        return False
    n = _name(rel)
    return bool(
        _exception_file_rule(rel)
        or n in ("guard.yml", "checks.yml", "locked-rules.yml", "rollout.yml", "updates.yml", "app.yml", "baseline.toml")
        or p == agentpaths.POLICY_FILE
        or _is_plant_manifest(rel)
        or _is_workflow_file(rel)
        or p in (".github/dependabot.yml", ".github/dependabot.yaml")
        or n == "gitleaks.toml" or n.endswith(".gitleaks.toml")
        or _is_rule_file(rel)
        or _agent_added_file(p)
        or is_codeowners(rel)
    )


def _agent_added_file(p: str) -> bool:
    return p == AGENT_ADDED_FILE


# ---------------------------------------------------------------- the detector

_RULES = (_rule_exception_file, _rule_guard, _rule_registry, _rule_policy, _rule_locked_rules, _rule_rollout,
          _rule_plants, _rule_tests, _rule_inline, _rule_workflow, _rule_dependabot, _rule_updates, _rule_app,
          _rule_gitleaks, _rule_scanner_rules, _rule_python_redefined, _rule_agent_added, _rule_net_tests,
          _rule_test_build, _rule_ruleset_floor, _rule_codeowners,
          _rule_py_test_config, _rule_solution)


def detect(base_root: Path, head_root: Path, changed: list) -> list:
    """list[Weakening] for the changed paths (repo-relative) between two checkouts."""
    out: list = []
    total_b = total_h = 0
    fewer: list = []
    for rel in sorted({str(c) for c in changed}):
        if agentpaths.norm(rel) is None:
            out.append(Weakening("unreadable", rel, "not a plain repo path"))
            continue
        try:
            base, head = _text(base_root, rel), _text(head_root, rel)
            for rule in _RULES:
                rule(rel, base, head, out)
        except _Unreadable as exc:
            out.append(Weakening("unreadable", rel, str(exc)))
            continue
        if _is_test_file(rel) or _is_net_test_source(rel, base, head):
            cb, ch = test_count(rel, base), test_count(rel, head)
            total_b += cb
            total_h += ch
            if ch < cb:
                fewer.append(rel)
    plain = {str(c) for c in changed if agentpaths.norm(str(c)) is not None}
    try:
        loaded = _plugin_files(Path(base_root), plain)
        for rel in sorted(plain):
            hit = next((m for m in loaded if rel == m or rel.endswith("/" + m)), None)
            if hit:
                out.append(Weakening("test_build_changed", rel, f"a pytest plugin {loaded[hit]} loads changed (its "
                                                                "hooks decide what pytest collects; a person changes it)"))
    except OSError:
        pass
    try:
        _gitleaks_default_ids_reused(Path(base_root), Path(head_root), plain, out)
    except (OSError, _Unreadable):  # an unreadable file is reported above
        pass
    try:
        _registry_stage(Path(base_root), Path(head_root), plain, out)
    except _Unreadable as exc:
        out.append(Weakening("unreadable", "<the check registry>", str(exc)))
    try:
        _codeowners_shadowed(Path(base_root), Path(head_root), {str(c) for c in changed}, out)
    except _Unreadable as exc:
        out.append(Weakening("unreadable", "CODEOWNERS", str(exc)))
    # FR12-1: the tests discovered over the changed test files (a test path, or a .NET source that names
    # a test framework; a source scan of the base and the head) never fall in an agent change. The files
    # the change leaves alone are the same on both sides. The run itself is the stronger judge (PR-06).
    if total_h < total_b and not any(w.rule in ("tests_fewer", "test_deleted") for w in out):
        out.append(Weakening("tests_fewer", fewer[0] if fewer else "<changed test files>",
                             f"{total_b} -> {total_h} tests discovered in {', '.join(fewer)[:200] or 'the changed test files'}"))
    return out
