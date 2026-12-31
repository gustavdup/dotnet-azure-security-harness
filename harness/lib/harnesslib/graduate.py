"""Graduate a beta check to core (4.0.0-beta.7, the beta group, PR D; plan J4, J9, MF6). A person's command.

  python -m harnesslib.graduate <ID> [--root harness|team] [--warn-until DATE|none] [--workflow NAME]
                                     [--dry-run] [--home DIR] [--today YYYY-MM-DD]

An agent builds a beta check under harness/beta/ (plan J1); it only warns, in the beta run, until a person
graduates it. Graduation moves the check's files into the core paths in one step, so no agent can still edit
a check that blocks (MF6), and the folder decides the stage (J2):

| runner  | moves to                                                                                       |
|---------|------------------------------------------------------------------------------------------------|
| module  | harness/lib/harnesslib/<module>.py, and the check to harness/config/checks.d/<ID>.yml with `stage: core`, `planned: true` (a person wires its job and removes `planned`, plan J9) and the default `warn_until` |
| semgrep | each rule file into the owning check's rules folder (PR-02-HX: PR-02-semgrep/rules, PR-05 for harness-abp-*), and a rule window harness/config/rules.d/<ID>.yml |
| checkov | each check file into PR-07-checkov/custom-checks/, and a rule window harness/config/rules.d/<ID>.yml |

and for every runner: plants/<ID>/ to harness/validate/plants/graduated/<ID>/, tests/<ID>/ to harness/tests/
(test_graduated_<id>_<name>.py; other files under harness/tests/fixtures/graduated/<id>/).

Refused (nothing changes): a check with no attack plant (plants/<ID>/attack/, files it must report) and no
control plant (plants/<ID>/control/, files it must pass); a rule id of the wrong shape (Semgrep harness-<name>,
Checkov HX_<NAME>: the prefixes keep them apart from registry packs and built-in CKV_ checks), written twice, or
already used by a core rule, a locked rule or another graduated check (review of #374, S6); a target file that
exists already; a module whose name is a harnesslib module; a date past the caps.

warn_until (J4): by default the check's `added` + 56 days when that day is still ahead, else none. A person may
pass another date (at most 90 days after `added` and 90 days ahead of today, policy.MAX_WARN_DAYS) or `none`.
For a module check it is the check's warn-until (an unlisted check warns until then, the lock table still
wins); for a rule check it is the rule window (existing findings of its rules warn until then, new findings
block at once, as for any rule of that check).

The command prints every file that now runs or is read in the trusted path, for the pull request body. The
pull request is a person's, needs the `harness-integrity-change` label (core paths it writes are integrity
locked) and a person's review. Run twice, the second run says the check is already graduated and changes
nothing. --root team: a team copy's overlay (team/beta/) is not built yet; refused with that reason.
"""
from __future__ import annotations

import argparse
import ast
import os
import re
import shutil
import sys
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

import yaml

from . import policy as P

DEFAULT_DAYS = 56          # plan J4: the 8 weeks of the owner's rule, counted from the check's `added`
MODULE_PACKAGE = "betachecks"
SEMGREP_DIRS = {"PR-02-HX": "github/pr-gate/PR-02-semgrep/rules", "PR-05": "github/pr-gate/PR-05-abp-guard/rules"}
CHECKOV_DIR = "github/pr-gate/PR-07-checkov/custom-checks"
LOCKED_RULES = "config/locked-rules.yml"
PLANTS_DIR = "validate/plants/graduated"
TESTS_DIR = "tests"
FIXTURES_DIR = "tests/fixtures/graduated"
# The core paths a beta check's files can join, relative to the harness folder (rule ids are read from these).
CORE_RULE_ROOTS = ("github",)


PLAIN_NAME = re.compile(r"^[A-Za-z0-9_.][A-Za-z0-9_.+-]*$")


class GraduateError(Exception):
    """A refusal: nothing was changed."""


# ---------------------------------------------------------------------------------------------- rule ids

def _strict(text: str):
    from .weaken import strict_load
    return strict_load(text)


def semgrep_rule_ids(text: str | None) -> list:
    """The rule ids of a Semgrep-style rule file, in order (repeats kept), [] when it does not read."""
    if text is None:
        return []
    try:
        doc = _strict(text)
    except yaml.YAMLError:
        return []
    if not isinstance(doc, dict) or not isinstance(doc.get("rules"), list):
        return []
    return [str(r["id"]) for r in doc["rules"] if isinstance(r, dict) and r.get("id")]


def last_part(rule_id: str) -> str:
    """The part of a Semgrep rule id a finding is reported (and windowed) under."""
    return str(rule_id).rsplit(".", 1)[-1]


def checkov_check_ids(text: str | None) -> tuple[list, list]:
    """(ids, problems) of a custom Checkov check, read from the Python syntax: a string `id=` keyword of a call, or
    a string assigned to `id` / `self.id`. A comment or a docstring never counts. A file that does not parse, or
    an `id=` that is neither a string nor a name, is a problem."""
    if text is None:
        return [], []
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError) as exc:
        return [], [f"does not parse as Python ({type(exc).__name__})"]
    ids, problems = [], []

    def lit(v):
        return v.value if isinstance(v, ast.Constant) and isinstance(v.value, str) else None

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            for kw in node.keywords:
                if kw.arg == "id":
                    v = lit(kw.value)
                    if v is not None:
                        ids.append(v)
                    elif not isinstance(kw.value, ast.Name):
                        problems.append("a check id that is not a plain string")
        elif isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            v = lit(node.value) if node.value is not None else None
            for t in targets:
                if v is not None and ((isinstance(t, ast.Name) and t.id == "id") or
                                      (isinstance(t, ast.Attribute) and t.attr == "id")):
                    ids.append(v)
    return ids, problems


def checkov_registered_ids(text: str | None) -> tuple[list, list]:
    """(ids, problems) as Checkov registers them: each class's __init__ makes one super().__init__(...) call whose
    `id=` keyword is a plain string, with no positional argument and no ** (so the id cannot come from elsewhere),
    and the file holds no other string `id`. The canary's reader (scanners.custom_check_ids) must see the same ids."""
    ids_any, problems = checkov_check_ids(text)
    if text is None or problems:
        return [], problems
    tree, ids = ast.parse(text), []
    for cls in [n for n in ast.walk(tree) if isinstance(n, ast.ClassDef)]:
        calls = [c for f in cls.body if isinstance(f, ast.FunctionDef) and f.name == "__init__" for c in ast.walk(f)
                 if isinstance(c, ast.Call) and isinstance(c.func, ast.Attribute) and c.func.attr == "__init__"]
        kw = {k.arg: k.value for c in calls for k in c.keywords}
        v = kw.get("id")
        if len(calls) != 1 or calls[0].args or None in kw or not (isinstance(v, ast.Constant) and isinstance(v.value, str)):
            problems.append(f"class {cls.name}: its id must be the keyword id=\"HX_<NAME>\" of the one super().__init__(...) "
                            "call of its __init__ (no positional argument, no **, no name)")
        else:
            ids.append(v.value)
    stray = sorted(set(ids_any) - set(ids))
    if stray:
        problems.append(f"a string `id` that is not a check's own id ({', '.join(stray)[:80]})")
    seen = re.findall(r'\bid\s*=\s*"(HX_[A-Z0-9_]+)"', text)
    if not problems and sorted(seen) != sorted(ids):
        problems.append("the id must be written id=\"HX_<NAME>\" with double quotes (the PR-07 canary reads it that way)")
    return ids, problems


def _strings(doc) -> list:
    if isinstance(doc, str):
        return [doc]
    if isinstance(doc, dict):
        return [s for v in doc.values() for s in _strings(v)]
    if isinstance(doc, list):
        return [s for v in doc for s in _strings(v)]
    return []


def _read(p: Path) -> str | None:
    try:
        return p.read_bytes().decode("utf-8", "replace") if p.is_file() and not p.is_symlink() else None
    except OSError:
        return None


def core_rule_ids(home: Path) -> dict:
    """Every rule id the core scanners load or name: {"semgrep": {last part}, "checkov": {id}, "locked": {last
    part}, "windows": {rule}}. Read widely (every .yml/.yaml under the core rule roots with a `rules:` list, every
    custom check), so an id counts as free only when it is nowhere in core."""
    from .weaken import _is_rule_file   # noqa: PLC0415 - the same test the weaken rules use for a rule file
    out = {"semgrep": set(), "checkov": set(), "locked": set(), "windows": set()}
    for root in CORE_RULE_ROOTS:
        base = home / root
        if not base.is_dir():
            continue
        for d, _dirs, files in os.walk(base):
            for f in files:
                p = Path(d) / f
                rel = "harness/" + p.relative_to(home).as_posix()
                if f.endswith(".py") and "custom-checks" in rel.lower():
                    out["checkov"] |= set(checkov_check_ids(_read(p))[0])
                elif _is_rule_file(rel) or f.endswith((".yml", ".yaml")):
                    out["semgrep"] |= {last_part(r) for r in semgrep_rule_ids(_read(p))}
    lr = _read(home / LOCKED_RULES)
    if lr:
        try:
            out["locked"] |= {last_part(x) for x in _strings(_strict(lr))}
        except yaml.YAMLError:
            pass
    try:
        out["windows"] |= {r for w in P.load_rule_windows(home / "config").windows for r in w.rules}
    except P.PolicyError as exc:
        raise GraduateError(f"harness/config/{P.RULE_WINDOWS}/ does not load: {exc}") from None
    return out


# ---------------------------------------------------------------------------------------------- the plan

@dataclass
class Plan:
    check_id: str
    runner: str
    moves: list = field(default_factory=list)       # (source, target) absolute paths
    writes: dict = field(default_factory=dict)      # target path -> text
    removes: list = field(default_factory=list)     # paths to delete (the beta fragment)
    warn_until: date | None = None
    notes: list = field(default_factory=list)
    done: bool = False                              # already graduated: nothing to do

    def trusted_paths(self, home: Path) -> list:
        """Every file that now runs or is read in the trusted path, repo-relative, sorted."""
        out = {_repo_rel(home, t) for _s, t in self.moves} | {_repo_rel(home, t) for t in self.writes}
        return sorted(out)


def _repo_rel(home: Path, p: Path) -> str:
    return "harness/" + Path(p).resolve().relative_to(Path(home).resolve()).as_posix()


def _files(folder: Path, what: str) -> list:
    """The plain files under folder, sorted; a link anywhere is refused (it would move what it points to)."""
    if not folder.exists():
        return []
    if folder.is_symlink() or not folder.is_dir():
        raise GraduateError(f"{what}: must be a plain folder, not a link or a file")
    out = []
    for d, dirs, files in os.walk(folder):
        for n in list(dirs) + files:
            p = Path(d) / n
            if not PLAIN_NAME.match(n):
                raise GraduateError(f"{what}: a file or folder name that is not plain ({n!r}; letters, digits, dot, "
                                    "underscore, plus and hyphen only, as the list for the pull request body shows "
                                    "it); rename it")
            if p.is_symlink():
                raise GraduateError(f"{what}: {p.relative_to(folder)} is a link; graduation moves plain files only")
        out += [Path(d) / f for f in files]
    return sorted(out)


def default_warn_until(added: date, today: date) -> date | None:
    """Plan J4: `added` + 56 days when that day is still ahead, else none (capped as policy caps any window)."""
    d = added + timedelta(days=DEFAULT_DAYS)
    if d <= today:
        return None
    return min(d, added + timedelta(days=P.MAX_WARN_DAYS), today + timedelta(days=P.MAX_WARN_DAYS))


def _warn_until(asked, added: date, today: date) -> date | None:
    if asked is None:
        return default_warn_until(added, today)
    if str(asked).lower() == "none":
        return None
    try:
        d = date.fromisoformat(str(asked))
    except ValueError:
        raise GraduateError(f"--warn-until must be YYYY-MM-DD or none, not {asked!r}") from None
    if d <= today:
        raise GraduateError(f"--warn-until {d} is not ahead of today ({today}); write a later date, or none")
    cap = min(added + timedelta(days=P.MAX_WARN_DAYS), today + timedelta(days=P.MAX_WARN_DAYS))
    if d > cap:
        raise GraduateError(f"--warn-until {d} is past the cap {cap} (at most {P.MAX_WARN_DAYS} days after added "
                            f"{added} and {P.MAX_WARN_DAYS} days ahead of today)")
    return d


def _no_target(p: Path, what: str) -> None:
    if p.exists() or p.is_symlink():
        raise GraduateError(f"{what}: {p} exists already; graduation never overwrites a file (rename the beta file, "
                            "or give the check another id)")
    for a in p.parents:
        if a.is_symlink() or (a.exists() and not a.is_dir()):
            raise GraduateError(f"{what}: {a} is a link or a file, so {p.name} cannot be written under it")
        if a.is_dir():
            break       # the first folder that exists: everything above it exists too


def plan(home: Path, check_id: str, *, root: str = "harness", warn_until=None, workflow: str = "pr-gate",
         today: date | None = None) -> Plan:
    """What graduating check_id would do (nothing is changed). Raises GraduateError for a refusal."""
    home = Path(home)
    today = today or datetime.now(timezone.utc).date()
    if root == "team":
        raise GraduateError("--root team: a team copy's overlay (team/beta/) is not built yet; it lands with the 4.0.0 "
                            "overlay work, and graduation in a copy then moves files within team/")
    if root != "harness":
        raise GraduateError(f"--root must be harness or team, not {root!r}")
    if not P.FRAGMENT_ID.match(str(check_id)) or len(str(check_id)) > P.FRAGMENT_ID_MAX:
        raise GraduateError(f"{check_id!r} is not a check id (letters and digits in parts joined by single hyphens)")
    beta = home / "beta"
    cfg = home / "config"
    frag = beta / P.BETA_FRAGMENTS / f"{check_id}.yml"
    core_frag = cfg / P.CORE_FRAGMENTS / f"{check_id}.yml"
    window = cfg / P.RULE_WINDOWS / f"{check_id}.yml"
    if not frag.exists():
        if core_frag.exists() or window.exists():
            return Plan(check_id, "", done=True,
                        notes=[f"{check_id} is already graduated ({_repo_rel(home, core_frag if core_frag.exists() else window)}); "
                               "nothing to do"])
        raise GraduateError(f"no beta check {check_id}: harness/beta/{P.BETA_FRAGMENTS}/{check_id}.yml does not exist "
                            "(the id is case sensitive)")
    try:
        reg = P.load_registry(cfg / "checks.yml")
    except P.PolicyError as exc:
        raise GraduateError(f"the registry does not load, so nothing is graduated: {exc}") from None
    c = reg.beta.get(check_id)
    if c is None:
        raise GraduateError(f"{check_id} is not a beta check of the registry")
    if workflow not in reg.workflows:
        raise GraduateError(f"--workflow must be a workflow section of checks.yml ({', '.join(sorted(reg.workflows))}), "
                            f"not {workflow!r}")
    if c.added > today + timedelta(days=1):
        raise GraduateError(f"{check_id}: added {c.added} is in the future; the core registry refuses that. Correct the "
                            "beta fragment first")
    pl = Plan(check_id, c.runner, warn_until=_warn_until(warn_until, c.added, today))
    pl.removes.append(frag)

    # Plants (plan: an attack case and a control case), read as files, never run here.
    plants = beta / "plants" / check_id
    attack = _files(plants / "attack", f"harness/beta/plants/{check_id}/attack")
    control = _files(plants / "control", f"harness/beta/plants/{check_id}/control")
    if not attack or not control:
        missing = [n for n, fs in (("attack plant", attack), ("control plant", control)) if not fs]
        raise GraduateError(f"{check_id} has no {' and no '.join(missing)}: a check graduates with "
                            f"harness/beta/plants/{check_id}/attack/ (files it must report) and "
                            f"harness/beta/plants/{check_id}/control/ (files it must pass), each with at least one file")
    for s in _files(plants, f"harness/beta/plants/{check_id}"):
        t = home / PLANTS_DIR / check_id / s.relative_to(plants)
        _no_target(t, "plant")
        pl.moves.append((s, t))

    # Tests.
    idl = check_id.lower().replace("-", "_")
    tests = beta / "tests" / check_id
    for s in _files(tests, f"harness/beta/tests/{check_id}"):
        r = s.relative_to(tests)
        if len(r.parts) == 1 and r.name.startswith("test_") and r.suffix == ".py":
            t = home / TESTS_DIR / f"test_graduated_{idl}_{r.name[len('test_'):]}"
        else:
            t = home / FIXTURES_DIR / idl / r
        _no_target(t, "test")
        pl.moves.append((s, t))

    if c.runner == "module":
        _plan_module(home, beta, c, pl, workflow, core_frag)
    elif c.runner in ("semgrep", "checkov"):
        _plan_rules(home, beta, c, pl, window)
    else:
        raise GraduateError(f"{check_id}: unknown runner {c.runner!r}")

    # Nothing of the check may stay behind under harness/beta/.
    left = [p for p in _files(beta, "harness/beta") if check_id in p.relative_to(beta).parts
            or p.relative_to(beta).as_posix() == f"lib/{MODULE_PACKAGE}/{idl}.py"]
    moved = {s for s, _t in pl.moves} | set(pl.removes)
    stray = [p.relative_to(beta).as_posix() for p in left if p not in moved]
    if stray:
        raise GraduateError(f"{check_id}: files of the check outside the layout graduation moves: {', '.join(stray)}")
    if pl.warn_until is None:
        pl.notes.append("no warn_until: the check blocks as soon as it runs (its `added` + 56 days has passed, or "
                        "--warn-until none)")
    return pl


def _entry_text(c, workflow: str, until: date | None) -> str:
    keys = [("id", c.id), ("name", c.name), ("owner", c.owner)]
    for k in ("title", "card", "protects", "tool", "group"):
        v = getattr(c, k)
        if v and v != c.id:
            keys.append((k, v))
    if c.severity != "high":
        keys.append(("severity", c.severity))
    keys += [("workflow", workflow), ("stage", "core"), ("mode", "full"), ("planned", True), ("added", c.added),
             ("issue", c.issue)]
    if until is not None:
        keys.append(("warn_until", until))
    head = (f"# Graduated from harness/beta/ by a person (python -m harnesslib.graduate, 4.0.0-beta.7).\n"
            f"# planned: true until a person wires its job (plan J9); then remove `planned`.\n")
    return head + yaml.safe_dump(dict(keys), sort_keys=False, allow_unicode=False)


def _plan_module(home: Path, beta: Path, c, pl: Plan, workflow: str, core_frag: Path) -> None:
    mod = c.id.lower().replace("-", "_")
    src = beta / "lib" / MODULE_PACKAGE / f"{mod}.py"
    if not src.is_file() or src.is_symlink():
        raise GraduateError(f"{c.id}: its module harness/beta/lib/{MODULE_PACKAGE}/{mod}.py is missing")
    lib = home / "lib" / "harnesslib"
    import keyword
    if mod in sys.stdlib_module_names or keyword.iskeyword(mod) or mod.startswith("test_") or mod in ("conftest", "yaml"):
        raise GraduateError(f"{c.id}: {mod}.py is a name Python or pytest reads as something else (a standard library "
                            "module, a keyword, a test file); give the check another id")
    if (lib / mod).exists() or (lib / f"{mod}.py").exists():
        raise GraduateError(f"{c.id}: harnesslib already has a module named {mod}; give the check another id")
    _no_target(core_frag, "core fragment")
    pl.moves.append((src, lib / f"{mod}.py"))
    pl.writes[core_frag] = _entry_text(c, workflow, pl.warn_until)
    pl.notes.append(f"wire its job (plan J9): a job in the {workflow} workflow that runs harnesslib/{mod}.py and writes "
                    f"the result for {c.id}, then remove `planned: true` from harness/config/{P.CORE_FRAGMENTS}/{c.id}.yml")


def _plan_rules(home: Path, beta: Path, c, pl: Plan, window: Path) -> None:
    folder = beta / "rules" / c.runner / c.id
    files = _files(folder, f"harness/beta/rules/{c.runner}/{c.id}")
    if not files:
        raise GraduateError(f"{c.id}: no rule files in harness/beta/rules/{c.runner}/{c.id}/")
    core = core_rule_ids(home)
    taken = (core["semgrep"] | core["locked"] if c.runner == "semgrep" else core["checkov"]) | core["windows"]
    seen: dict = {}
    problems: list = []
    ids: list = []
    owners: set = set()
    for f in files:
        rel = f"harness/beta/rules/{c.runner}/{c.id}/{f.relative_to(folder).as_posix()}"
        if f.parent != folder:
            problems.append(f"{rel}: rule files sit in the check's folder itself, not in a subfolder")
            continue
        text = _read(f)
        if c.runner == "semgrep":
            if not f.name.endswith((".yml", ".yaml")):
                problems.append(f"{rel}: not a Semgrep rule file (.yml or .yaml)")
                continue
            found, bad = semgrep_rule_ids(text), []
            if not found:
                bad.append("no rule ids read (a `rules:` list of rules with an id)")
        else:
            if not f.name.endswith(".py"):
                problems.append(f"{rel}: not a custom Checkov check (.py)")
                continue
            found, bad = checkov_registered_ids(text)
            if not found and not bad:
                bad.append("no check id read (a string `id` of one check class)")
        problems += [f"{rel}: {b}" for b in bad]
        for r in found:
            check = "PR-07" if c.runner == "checkov" else ("PR-05" if r.startswith("harness-abp-") else "PR-02-HX")
            why = P.rule_id_problem(check, r)
            if why:
                problems.append(f"{rel}: {why}")
            elif r in seen:
                problems.append(f"{rel}: rule id {r} is written twice (also in {seen[r]})")
            elif last_part(r) in taken or r in taken:
                problems.append(f"{rel}: rule id {r} is already used by a core rule, a locked rule or a graduated check; "
                                "give it a new id")
            else:
                ids.append(r)
                owners.add(check)
            seen.setdefault(r, rel)
    if len(owners) > 1:
        problems.append(f"{c.id}: its rules would join more than one check ({', '.join(sorted(owners))}: harness-abp-* "
                        "rules report to PR-05, other harness-* rules to PR-02-HX); split it into one beta check per check")
    if problems:
        raise GraduateError("; ".join(problems))
    owner = next(iter(owners))
    target_dir = home / (CHECKOV_DIR if c.runner == "checkov" else SEMGREP_DIRS[owner])
    idl = c.id.lower().replace("-", "_")
    for f in files:
        t = target_dir / f"{idl}_{f.name}"
        _no_target(t, "rule file")
        pl.moves.append((f, t))
    _no_target(window, "rule window")
    if c.runner == "checkov":
        pl.notes.append(f"extend the PR-07 canary (harness/{CHECKOV_DIR.rsplit('/', 1)[0]}/canary/) so that {', '.join(ids)} "
                        "fails on it: every custom check must fail on the canary, or PR-07 stops with a configuration error")
    doc = {"id": c.id, "check": owner, "added": c.added, "issue": c.issue}
    if pl.warn_until is not None:
        doc["warn_until"] = pl.warn_until
    doc["rules"] = ids
    pl.writes[window] = ("# Graduated from harness/beta/ by a person (python -m harnesslib.graduate, 4.0.0-beta.7).\n"
                         "# Until warn_until, existing findings of these rules warn; new findings block at once.\n"
                         + yaml.safe_dump(doc, sort_keys=False, allow_unicode=False))


# ---------------------------------------------------------------------------------------------- apply

def apply(home: Path, pl: Plan) -> None:
    """Make the moves and writes of a plan, then remove the beta fragment and the check's empty beta folders."""
    if pl.done:
        return
    moved, written = [], []
    try:
        for t in [t for _s, t in pl.moves] + list(pl.writes):
            Path(t).parent.mkdir(parents=True, exist_ok=True)
        for s, t in pl.moves:
            shutil.move(str(s), str(t))
            moved.append((s, t))
        for t, text in pl.writes.items():
            written.append(t)
            Path(t).write_text(text, encoding="utf-8")
    except OSError as exc:
        for t in written:
            Path(t).unlink(missing_ok=True)
        for s, t in reversed(moved):
            shutil.move(str(t), str(s))
        raise GraduateError(f"could not write ({type(exc).__name__}: {exc}); every move was undone") from None
    for p in pl.removes:
        Path(p).unlink()
    beta = Path(home) / "beta"
    for sub in (f"plants/{pl.check_id}", f"tests/{pl.check_id}", f"rules/{pl.runner}/{pl.check_id}"):
        d = beta / sub
        if d.is_dir():
            for dd in sorted((x for x in d.rglob("*") if x.is_dir()), key=lambda x: len(x.parts), reverse=True):
                dd.rmdir()
            d.rmdir()


def report(home: Path, pl: Plan, dry_run: bool) -> str:
    if pl.done:
        return "\n".join(pl.notes) + "\n"
    out = [f"{'Would graduate' if dry_run else 'Graduated'} {pl.check_id} (runner {pl.runner}); warn_until: "
           f"{pl.warn_until.isoformat() if pl.warn_until else 'none'}", "", "Moves:"]
    out += [f"  {_repo_rel(home, s)} -> {_repo_rel(home, t)}" for s, t in pl.moves]
    out += ["Writes:"] + [f"  {_repo_rel(home, t)}" for t in pl.writes]
    out += ["Removes:"] + [f"  {_repo_rel(home, p)}" for p in pl.removes]
    out += ["", "Files that now run or are read in the trusted path (for the pull request body):"]
    out += [f"- `{p}`" for p in pl.trusted_paths(home)]
    out += ["", "Next:", "- open the pull request yourself; it needs the `harness-integrity-change` label and a person's review"]
    out += [f"- {n}" for n in pl.notes]
    return "\n".join(out) + "\n"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m harnesslib.graduate", description=__doc__.splitlines()[0])
    ap.add_argument("check_id")
    ap.add_argument("--root", default="harness", choices=("harness", "team"))
    ap.add_argument("--warn-until", default=None, help="YYYY-MM-DD or none (default: added + 56 days when ahead)")
    ap.add_argument("--workflow", default="pr-gate", help="the checks.yml workflow section of a module check")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--home", default=None, help="the harness folder (default: this harness)")
    ap.add_argument("--today", default=None, help=argparse.SUPPRESS)
    a = ap.parse_args(argv)
    from . import paths
    home = Path(a.home) if a.home else paths.home()
    today = date.fromisoformat(a.today) if a.today else None
    try:
        pl = plan(home, a.check_id, root=a.root, warn_until=a.warn_until, workflow=a.workflow, today=today)
        if not a.dry_run:
            apply(home, pl)
    except GraduateError as exc:
        print(f"graduate: refused, nothing changed: {exc}", file=sys.stderr)
        return 2
    sys.stdout.write(report(home, pl, a.dry_run))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
