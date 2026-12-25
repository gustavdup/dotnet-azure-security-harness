"""Workflows an agent may add to (4.0.0, owner decision 23 Dec 2026, DECISIONS-4.0 D13). Agent-locked.

In the harness repo only, a task of category new-gate or harness-fix with a person's go-ahead may add a
workflow file, or extend one that is not locked, when the task's harness-written "May change:" line
names that exact path. Additive only: nothing that exists is removed, narrowed or changed. HX-BOTPR and
the runner's guard before push (botpr.workflow_edit_problems) call problems(); the rule always runs
from the base commit's harness code, so a pull request can never bring its own rule.

What an added part may hold, because a pull request's workflows run before anyone reviews it:
- steps that only `uses:` an action from harness/config/agent-workflow-actions.yml (locked), pinned
  to a full commit id the base commit's workflows already use for that action (or listed there),
  with only the inputs that file allows; never `run:`, `env:`, `shell:` or a local or Docker action;
- jobs with their own permissions, at most contents: read, actions: read, security-events: write,
  a timeout, a hosted runner; never `container`, `services`, `environment`, `env` or a reusable call;
- triggers push, pull_request and schedule only; filters only on a new trigger (push: branches, tags,
  paths; pull_request: branches, paths and the types opened, synchronize, reopened, ready_for_review);
  an existing trigger stays as it is, except that schedule may gain entries (cron fields in range);
- nothing GitHub would refuse, which would stop the whole file (SEC5-5): needs only names another job
  of the file (no cycle), job ids unique ignoring case, step ids unique per job, one `on` key, and an
  added job's `if:` only from ALLOWED_IFS;
- no check name that is reserved (Final verdict, Branch verdict, HX-BOTPR) or that a base workflow or
  job already uses (SEC5-6); pins only from the step `uses:` values of the default branch commit's
  workflows, never a comment or the task branch (SEC5-2);
- no `secrets`, and no expression other than `${{ matrix.<name> }}` (whose values must then pass the
  input's own pattern).
Locked whatever the task: self-improve*, release* and every gate workflow by name; by content any
workflow that is reusable (workflow_call, shared with product repos), has a trigger other than push,
pull_request, schedule, workflow_dispatch or merge_group, reads a secret, names an environment, calls
a reusable workflow or holds any write permission other than security-events.

Text is checked before YAML is read: no byte order mark, carriage return or tab, added lines printable
ASCII, no anchor, alias, tag, merge key, duplicate key or second document, no YAML 1.1-only scalar
(yes, no, on, off, octal, sexagesimal) a GitHub parser would read differently.
"""
from __future__ import annotations

import difflib
import fnmatch
import itertools
import re
from pathlib import Path, PurePosixPath

import yaml

KIND = "additive"
HARNESS_HOME = Path(__file__).resolve().parents[2]
CONFIG_REL = "harness/config/agent-workflow-actions.yml"
CONFIG = HARNESS_HOME / "config" / "agent-workflow-actions.yml"
# HX-VERSIONS lists every action and runner a workflow may use (agent-locked); an added part must use listed ones.
VERSIONS = HARNESS_HOME / "versions.yml"
WORKFLOWS_DIR = ".github/workflows"
# The workflow the coverage detector names for a code scanning gap an allowlisted action can read.
SCAN_WORKFLOW = ".github/workflows/code-scan-extra.yml"
# Its guide entry (harness/docs/USING.md) lists this schedule; a different cron would leave the guide stale.
SCAN_CRON = "23 5 * * 1"

NEVER_EDITABLE = frozenset({"pr-gate", "gate", "release", "self-improve", "repo-nightly", "repo-watch",
                            "full-scan", "full-scan-harness", "dependabot-auto-merge", "codeql"})
NEVER_PREFIXES = ("self-improve", "release")
SAFE_TRIGGERS = frozenset({"push", "pull_request", "schedule", "workflow_dispatch", "merge_group"})
NEW_TRIGGERS = ("push", "pull_request", "schedule")
FILTER_LISTS = ("branches", "tags", "paths", "types")
ALLOWED_PERMISSIONS = {"contents": {"read", "none"}, "actions": {"read", "none"},
                       "security-events": {"read", "write", "none"}}
# Token scopes GitHub knows (SEC6-3: an unknown scope is refused by GitHub even with `none`, and the file
# then does not start). vulnerability-alerts and copilot-requests: the harness's own workflows use them.
KNOWN_SCOPES = frozenset({"actions", "artifact-metadata", "attestations", "checks", "contents", "deployments",
                          "discussions", "id-token", "issues", "models", "packages", "pages", "pull-requests",
                          "repository-projects", "security-events", "statuses", "vulnerability-alerts",
                          "copilot-requests"})
NEW_FILE_TOP = ("name", "on", "permissions", "jobs")
NEW_JOB_KEYS = ("name", "runs-on", "permissions", "needs", "if", "strategy", "timeout-minutes", "steps")
NEW_STEP_KEYS = ("name", "id", "uses", "with", "timeout-minutes")
MAX_TIMEOUT = 360
# Filters an added trigger may hold (SEC5-5: GitHub refuses a filter the event does not have, and then
# the whole file stops running) and the pull_request activity types a scan needs.
TRIGGER_FILTERS = {"push": ("branches", "tags", "paths"), "pull_request": ("branches", "paths", "types"), "schedule": ()}
PR_TYPES = frozenset({"opened", "synchronize", "reopened", "ready_for_review"})
# The only `if:` an added job may hold (SEC5-5): a free condition can be one GitHub refuses, or read
# event values, variables or the token.
ALLOWED_IFS = frozenset({"vars.HARNESS_CODE_SECURITY == 'true'"})
# Check names an added workflow or job may never carry (SEC5-6): the required check, the gate's verdict
# the release preflight reads, and the agent guard. Names a base workflow already uses are refused too.
RESERVED_CHECK_NAMES = frozenset({"verdict", "final verdict", "branch verdict", "hx-botpr"})
_CRON_RANGES = ((0, 59), (0, 23), (1, 31), (1, 12), (0, 6))

_PATH = re.compile(r"^\.github/workflows/[a-z0-9][a-z0-9-]{0,60}\.ya?ml$")
_USES = re.compile(r"^([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)((?:/[A-Za-z0-9_.-]+)*)@([0-9a-f]{40})$")
_PIN_IN_TEXT = re.compile(r"uses:\s*['\"]?([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)(?:/[A-Za-z0-9_./-]*)?@([0-9a-f]{40})['\"]?"
                          r"(?:[ ]+#[ ]*(\S+))?")
_MATRIX_REF = re.compile(r"\$\{\{\s*matrix\.([A-Za-z0-9_-]+)\s*\}\}")
_RUNNER = re.compile(r"^(ubuntu|windows|macos)-[a-z0-9.]{1,12}$")
_CRON = re.compile(r"^[0-9*/,-]+( [0-9*/,-]+){4}$")
_PLAIN = re.compile(r"^[A-Za-z0-9_.+/*-]{1,80}$")
_NAME = re.compile(r"^[A-Za-z0-9_ .,:()/+-]{1,80}$")
_ID = re.compile(r"^[A-Za-z_][A-Za-z0-9_-]{0,50}$")
_YAML11 = re.compile(r"^(?:y|n|yes|no|on|off|[-+]?0[0-7]+|[-+]?0x[0-9a-fA-F]+|[-+]?0b[01]+|[-+]?\d+(?::\d+)+(?:\.\d*)?|"
                     r"[-+]?\.(?:inf|nan))$", re.I)
# SEC6-3: the spellings of a plain bool, int or float that YAML 1.2 (GitHub) and PyYAML (YAML 1.1, the
# rule) read as the same value. Any other spelling PyYAML resolves to bool, int or float (`true:` for
# `on:`, `3_0`, `True`, `+0x1`) or that YAML 1.2 reads as a number while PyYAML reads text (`1e3`,
# `0o17`) is refused: the rule would compare one file and GitHub run another.
_CORE_SPELLING = {
    "tag:yaml.org,2002:bool": re.compile(r"^(?:true|false)$"),
    "tag:yaml.org,2002:int": re.compile(r"^-?(?:0|[1-9][0-9]*)$"),
    "tag:yaml.org,2002:float": re.compile(r"^-?(?:0|[1-9][0-9]*)\.[0-9]+$"),
}
_CORE_NUMBER_TEXT = re.compile(r"^[-+]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)[eE][-+]?[0-9]+$|^0o[0-7]+$|^[-+]?\.(?:inf|nan)$", re.I)


class Refused(Exception):
    """The text cannot be read in one safe way: nothing about it can be proven."""


# ---------------------------------------------------------------- the action list (harness tree only)


def load_actions(path: Path | None = None) -> dict:
    """The allowlist, checked. Unreadable or malformed raises Refused: no action is then allowed."""
    p = Path(path or CONFIG)
    try:
        from .weaken import strict_load     # SEC11-1: agent-actions.yml is agent-writable (new-gate)
        data = strict_load(p.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
        raise Refused(f"{CONFIG_REL} cannot be read ({type(exc).__name__})") from None
    if not isinstance(data, dict) or data.get("version") != 1 or not isinstance(data.get("actions"), list):
        raise Refused(f"{CONFIG_REL}: version 1 and an actions list are needed")
    actions = []
    for i, a in enumerate(data["actions"]):
        if not isinstance(a, dict) or not set(a) <= {"uses", "inputs", "list_inputs", "require", "need", "new_jobs_only"} \
                or not isinstance(a.get("uses"), str) or not isinstance(a.get("inputs") or {}, dict):
            raise Refused(f"{CONFIG_REL}: actions[{i}] is not an action entry")
        try:
            inputs = {str(k): re.compile(str(v)) for k, v in (a.get("inputs") or {}).items()}
        except re.error:
            raise Refused(f"{CONFIG_REL}: actions[{i}] has a pattern that is not a regular expression") from None
        actions.append({"uses": a["uses"].lower(), "inputs": inputs, "list_inputs": [str(x) for x in a.get("list_inputs") or []],
                        "require": {str(k): str(v) for k, v in (a.get("require") or {}).items()},
                        "need": [str(x) for x in a.get("need") or []],
                        "new_jobs_only": a.get("new_jobs_only") is True})
    pins: dict = {}
    for i, p_ in enumerate(data.get("pins") or []):
        if not isinstance(p_, dict) or not re.fullmatch(r"[0-9a-f]{40}", str(p_.get("sha") or "")) \
                or not re.fullmatch(r"[a-z0-9_.-]+/[a-z0-9_.-]+", str(p_.get("action") or "").lower()):
            raise Refused(f"{CONFIG_REL}: pins[{i}] needs action (owner/repo) and sha (40 characters)")
        pins.setdefault(str(p_["action"]).lower(), set()).add(str(p_["sha"]))
    return {"actions": actions, "pins": pins}


def _entry_for(action: str, cfg: dict) -> dict | None:
    for a in cfg["actions"]:
        if fnmatch.fnmatchcase(action, a["uses"]) and action.count("/") == a["uses"].count("/"):
            return a
    return None


def listed_in_versions(path: Path | None = None) -> tuple:
    """({action owner/repo}, {runner labels}) harness/versions.yml lists. Unreadable raises Refused."""
    try:
        data = yaml.safe_load(Path(path or VERSIONS).read_text(encoding="utf-8"))
        comps = [c for c in data["components"] if isinstance(c, dict)]
    except (OSError, UnicodeDecodeError, yaml.YAMLError, KeyError, TypeError) as exc:
        raise Refused(f"harness/versions.yml cannot be read ({type(exc).__name__})") from None
    return ({str(c.get("id")).lower() for c in comps if c.get("type") == "action"},
            {str(c.get("id")).lower() for c in comps if c.get("type") == "runner"})


_PIN_LINE = re.compile(r"^[ ]*(?:-[ ]+)?uses:[ ]*['\"]?([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)(?:/[A-Za-z0-9_./-]*)?@([0-9a-f]{40})['\"]?"
                       r"(?:[ ]+#[ ]*(\S+))?[ ]*$")


def _step_pins(doc) -> set:
    """{(owner/repo, commit id)} of the step `uses:` values of a parsed workflow (never comments,
    never text inside a run: script)."""
    out: set = set()
    jobs = doc.get("jobs") if isinstance(doc, dict) else None
    for job in (jobs or {}).values() if isinstance(jobs, dict) else ():
        for step in (job.get("steps") or []) if isinstance(job, dict) and isinstance(job.get("steps"), list) else ():
            m = _USES.match(str(step.get("uses") or "")) if isinstance(step, dict) else None
            if m:
                out.add((f"{m.group(1)}/{m.group(2)}".lower(), m.group(4)))
    return out


def known_pins(root, cfg: dict | None = None) -> dict:
    """{owner/repo: {commit id: {version comments}}} the workflows in root's .github/workflows pin,
    plus the list's pins (no comment known: any `vX...` comment). A pin counts only as a step's
    `uses:` value of the parsed workflow (SEC5-2): a comment or a run: script that names a commit id
    teaches nothing. root must be a tree of the default branch commit the task started from, never
    the task branch (the caller's job). A workflow that cannot be parsed gives no pin."""
    out: dict = {}
    for k, v in ((cfg or {}).get("pins") or {}).items():
        for sha in v:
            out.setdefault(k, {}).setdefault(sha, set())
    d = Path(root) / WORKFLOWS_DIR if root is not None else None
    if d is not None and d.is_dir() and not d.is_symlink():
        for f in sorted(d.iterdir()):
            if f.suffix in (".yml", ".yaml") and f.is_file() and not f.is_symlink():
                text = f.read_bytes().decode("utf-8", "replace")
                try:
                    real = _step_pins(yaml.safe_load(text))
                except yaml.YAMLError:
                    continue
                for repo, sha in real:
                    out.setdefault(repo, {}).setdefault(sha, set())
                for line in text.split("\n"):
                    m = _PIN_LINE.match(line)
                    if m and (m.group(1).lower(), m.group(2)) in real and m.group(3):
                        out[m.group(1).lower()][m.group(2)].add(m.group(3))
    return out


def _workflow_names(root) -> list:
    d = Path(root) / WORKFLOWS_DIR if root is not None else None
    if d is None or not d.is_dir():
        return []
    return [f.name for f in d.iterdir()]


# ---------------------------------------------------------------- reading the text


class _Strict(yaml.SafeLoader):
    pass


def _mapping(loader, node, deep=False):
    seen = set()
    for k, _v in node.value:
        if k.tag == "tag:yaml.org,2002:merge":
            raise Refused("a merge key (<<)")
        key = loader.construct_object(k, deep=deep)
        if key in seen:
            raise Refused(f"the key {str(key)[:40]!r} appears twice in one mapping")
        seen.add(key)
    return loader.construct_mapping(node, deep=deep)


_Strict.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _mapping)


def _spelling_problem(node, top_key: bool = False, key: bool = False) -> str:
    """SEC6-3: a plain scalar whose spelling YAML 1.2 and PyYAML may read differently ('' when none)."""
    if not isinstance(node, yaml.ScalarNode) or node.style is not None:
        return ""
    if top_key and node.value == "on":
        return ""
    if key and node.tag == "tag:yaml.org,2002:bool":
        return node.value     # a key PyYAML reads as True or False: `true:` for `on:` at the top level
    pat = _CORE_SPELLING.get(node.tag)
    if pat is not None and not pat.match(node.value):
        return node.value
    if node.tag == "tag:yaml.org,2002:str" and _CORE_NUMBER_TEXT.match(node.value):
        return node.value
    return ""


def _spellings(node, out: list, top: bool = True) -> None:
    if isinstance(node, yaml.ScalarNode):
        bad = _spelling_problem(node)
        if bad:
            out.append(bad)
    elif isinstance(node, yaml.SequenceNode):
        for x in node.value:
            _spellings(x, out, False)
    elif isinstance(node, yaml.MappingNode):
        for k, v in node.value:
            bad = _spelling_problem(k, top_key=top, key=True) if isinstance(k, yaml.ScalarNode) else ""
            if bad:
                out.append(bad)
            elif not isinstance(k, yaml.ScalarNode):
                _spellings(k, out, False)
            _spellings(v, out, False)


def _plain_scalars(node, out, key=False):
    if isinstance(node, yaml.ScalarNode):
        if node.style is None and not key:
            out.append(node.value)
    elif isinstance(node, yaml.SequenceNode):
        for x in node.value:
            _plain_scalars(x, out)
    elif isinstance(node, yaml.MappingNode):
        for k, v in node.value:
            if not (isinstance(k, yaml.ScalarNode) and k.value == "on"):
                _plain_scalars(k, out, key=False)
            _plain_scalars(v, out)


def parse(text: str) -> dict:
    """The workflow as one mapping, read strictly (see the module text). Raises Refused."""
    if text.startswith("\ufeff"):
        raise Refused("a byte order mark")
    if "\r" in text:
        raise Refused("a carriage return")
    if "\t" in text:
        raise Refused("a tab character")
    try:
        for tok in yaml.scan(text):
            if isinstance(tok, (yaml.AnchorToken, yaml.AliasToken, yaml.TagToken)):
                raise Refused("an anchor, alias or tag")
            if isinstance(tok, (yaml.DocumentEndToken, yaml.DirectiveToken)):
                raise Refused("a document end or directive")
        nodes = list(yaml.compose_all(text, Loader=_Strict))
        if len(nodes) != 1 or nodes[0] is None:
            raise Refused("not exactly one YAML document")
        odd: list = []
        _plain_scalars(nodes[0], odd)
        bad = [x for x in odd if _YAML11.match(x)]
        _spellings(nodes[0], bad)
        if bad:
            raise Refused(f"a value YAML parsers read differently: {bad[0][:20]!r} (quote it)")
        doc = yaml.load(text, Loader=_Strict)  # noqa: S506 - _Strict is a SafeLoader
    except yaml.YAMLError as exc:
        raise Refused(f"not valid YAML ({str(exc).splitlines()[0][:80]})") from None
    if not isinstance(doc, dict):
        raise Refused("not a mapping")
    return doc


def triggers(doc: dict) -> dict:
    on = doc.get("on", doc.get(True))
    if isinstance(on, str):
        return {on: None}
    if isinstance(on, list):
        return {str(t): None for t in on}
    if isinstance(on, dict):
        return {str(k): v for k, v in on.items()}
    return {}


def _walk_strings(v):
    if isinstance(v, dict):
        for k, x in v.items():
            yield str(k)
            yield from _walk_strings(x)
    elif isinstance(v, list):
        for x in v:
            yield from _walk_strings(x)
    elif isinstance(v, str):
        yield v


def _permission_problems(perm, where: str) -> list:
    if perm is None or perm == {}:
        return []
    if not isinstance(perm, dict):
        return [f"{where}: permissions {str(perm)[:20]} (a write-all or read-all token)"]
    out = []
    for k, v in perm.items():
        if str(v) not in ALLOWED_PERMISSIONS.get(str(k), {"none"} if str(k) in KNOWN_SCOPES else set()):
            out.append(f"{where}: {k}: {v}")
    return out


def locked_by_content(text: str) -> str:
    """Why a workflow is never agent-editable by what it holds ('' when it is not locked that way)."""
    try:
        doc = yaml.safe_load(text)
    except yaml.YAMLError:
        return "it is not valid YAML"
    if not isinstance(doc, dict):
        return "it is not a workflow mapping"
    trig = set(triggers(doc))
    if "workflow_call" in trig:
        return "a reusable workflow (workflow_call): shared with product repos"
    other = sorted(trig - SAFE_TRIGGERS)
    if other:
        return f"it runs on {', '.join(other)}"
    if re.search(r"\bsecrets\b", text):
        return "it reads secrets"
    if re.search(r"(?m)^\s*environment\s*:", text):
        return "it uses an environment"
    perms = _permission_problems(doc.get("permissions"), "top level")
    for jid, job in (doc.get("jobs") or {}).items() if isinstance(doc.get("jobs"), dict) else ():
        if isinstance(job, dict):
            if "uses" in job:
                return f"job {jid} calls a reusable workflow"
            perms += _permission_problems(job.get("permissions"), f"job {jid}")
    if perms:
        return f"it holds a permission beyond contents: read, actions: read and security-events: write ({perms[0][:80]})"
    return ""


def locked_by_name(rel: str) -> str:
    stem = PurePosixPath(rel).stem.lower()
    if stem in NEVER_EDITABLE or stem.startswith(NEVER_PREFIXES):
        return "a gate, release or self-improvement workflow"
    return ""


# ---------------------------------------------------------------- what an added part may hold


def _expr_problems(value, where: str) -> list:
    out = []
    for s in _walk_strings(value):
        rest = _MATRIX_REF.sub("", s)
        if "${{" in rest or "}}" in rest:
            out.append(f"{where}: an expression other than ${{{{ matrix.<name> }}}}: {s[:60]!r}")
        if re.search(r"\bsecrets\b", s, re.I):
            out.append(f"{where}: names secrets")
    return out


def _scalar_text(v) -> str | None:
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (int, str)) and not isinstance(v, bool):
        return str(v)
    return None


# Plain ASCII white space only: the trim of a list value. A value of a list input is an ASCII id, so any
# other character (Unicode white space, a byte order mark, a control character) is refused rather than
# trimmed: Python's and JavaScript's ideas of white space differ.
_JS_TRIM = re.compile(r"^[ \t\r\n]+|[ \t\r\n]+$")
_NOT_PLAIN = re.compile(r"[^\x20-\x7e\t\r\n]")


def list_values(text: str) -> tuple[list, str]:
    """(values, problem) of a list input, split the way the action splits it (SEC9-1): CodeQL splits
    `languages` and `queries` on commas only and trims each part. So a value holding white space inside
    (`a b`, one value per line) is one value CodeQL does not know, and an empty part (`a,`, `,a`, `a,,b`)
    is an empty value: both stop the scan at its init step. Refused, as is a value given twice."""
    bad = _NOT_PLAIN.search(str(text))
    if bad:
        return [], f"holds the character U+{ord(bad.group()):04X} (a list value is plain ASCII)"
    parts = [_JS_TRIM.sub("", p) for p in str(text).split(",")]
    if not any(parts):
        return [], "is an empty list (set at least one value)"
    if not all(parts):
        return [], "has an empty value (a leading, trailing or doubled comma; values are comma separated)"
    spaced = next((p for p in parts if re.search(r"[ \t\r\n]", p)), None)
    if spaced is not None:
        return [], (f"value {spaced[:40]!r} holds white space (the action splits on commas only: "
                    "separate values with a comma)")
    if len(set(parts)) != len(parts):
        return [], "names a value twice"
    return parts, ""


def _input_problems(entry: dict, key: str, value, where: str, matrix: dict, added_matrix: dict | None = None) -> list:
    """One with: value of an added step (or the added part of an existing list input)."""
    rx = next((r for k, r in entry["inputs"].items() if fnmatch.fnmatchcase(key, k)), None)
    if rx is None:
        return [f"{where}: input {key!r} is not allowed for {entry['uses']} ({CONFIG_REL})"]
    text = _scalar_text(value)
    if text is None:
        return [f"{where}: input {key} is not a plain value"]
    if not text.strip():
        # SEC8-1: an action reads an empty input as not set (codeql init then detects the languages itself)
        return [f"{where}: input {key} is empty (set a value; an empty input means the action decides)"]
    m = _MATRIX_REF.fullmatch(text.strip())
    if m:
        name = m.group(1)
        if name not in matrix:
            return [f"{where}: input {key} names matrix.{name}, which the job does not have"]
        vals = (added_matrix or {}).get(name, matrix[name]) if added_matrix is not None else matrix[name]
        values = [_scalar_text(x) for x in vals]
        if not values:
            return [f"{where}: input {key} names matrix.{name}, which has no values"]
    elif "${{" in text:
        return [f"{where}: input {key}: an expression inside a longer value"]
    elif key in entry["list_inputs"]:
        values, problem = list_values(text)
        if problem:
            return [f"{where}: input {key} {problem}"]
    else:
        values = [text]
    bad = [v for v in values if v is None or not rx.fullmatch(v)]
    if bad:
        return [f"{where}: input {key}: value {str(bad[0])[:40]!r} is not allowed"]
    return []


def _new_step_problems(step, where: str, cfg: dict, pins: dict, new_job: bool, matrix: dict) -> list:
    if not isinstance(step, dict):
        return [f"{where}: not a step mapping"]
    extra = sorted(set(map(str, step)) - set(NEW_STEP_KEYS))
    if extra:
        return [f"{where}: {', '.join(extra)} (an added step only uses an action: name, id, uses, with, timeout-minutes)"]
    uses = str(step.get("uses") or "")
    m = _USES.match(uses)
    if not m:
        return [f"{where}: uses {uses[:80]!r} is not owner/repo@<40-character commit id>"]
    repo = f"{m.group(1)}/{m.group(2)}".lower()
    action = (repo + m.group(3)).lower()
    entry = _entry_for(action, cfg)
    if entry is None:
        return [f"{where}: {action} is not in {CONFIG_REL}"]
    out = []
    if repo not in cfg.get("versions_actions", ()):
        out.append(f"{where}: {repo} is not listed in harness/versions.yml (HX-VERSIONS would fail)")
    if m.group(4) not in pins.get(repo, {}):
        out.append(f"{where}: {action}@{m.group(4)[:12]} is a commit no workflow of the base commit pins for {repo}")
    if entry["new_jobs_only"] and not new_job:
        out.append(f"{where}: {action} may only be added in a new job")
    with_ = step.get("with") or {}
    if not isinstance(with_, dict):
        return out + [f"{where}: with is not a mapping"]
    for k, v in with_.items():
        out += _input_problems(entry, str(k), v, f"{where}.with", matrix)
    for k, v in entry["require"].items():
        if _scalar_text(with_.get(k)) != v:
            out.append(f"{where}: {action} needs with: {k}: {v}")
    for k in entry.get("need") or ():
        # SEC8-1: set and not empty (an empty or blank value is the same as not set for the action)
        if k not in with_ or not (_scalar_text(with_.get(k)) or "").strip():
            out.append(f"{where}: {action} needs with: {k} (set it; nothing is detected for an added step)")
    if "timeout-minutes" in step and not (type(step["timeout-minutes"]) is int and 0 < step["timeout-minutes"] <= MAX_TIMEOUT):
        out.append(f"{where}: timeout-minutes must be 1 to {MAX_TIMEOUT}")
    if "name" in step and not _NAME.match(_MATRIX_REF.sub("x", str(step["name"]))):
        out.append(f"{where}: name {str(step['name'])[:40]!r} has characters that are not allowed")
    # SEC6-3: a step id is a plain literal (GitHub refuses an expression there and an id starting with __)
    if "id" in step and (type(step["id"]) is not str or not _ID.match(step["id"]) or step["id"].startswith("__")):
        out.append(f"{where}: id {str(step['id'])[:40]!r} has characters that are not allowed (a plain id, no expression)")
    return out


def _matrix_of(job: dict, where: str, out: list) -> dict:
    strat = job.get("strategy")
    if strat is None:
        return {}
    if not isinstance(strat, dict) or not set(map(str, strat)) <= {"matrix", "fail-fast", "max-parallel"}:
        out.append(f"{where}.strategy: only matrix, fail-fast and max-parallel")
        return {}
    # SEC6-3: GitHub reads fail-fast as a boolean and max-parallel as a number, and refuses an empty matrix
    if "fail-fast" in strat and type(strat["fail-fast"]) is not bool:
        out.append(f"{where}.strategy.fail-fast: true or false")
    if "max-parallel" in strat and not (type(strat["max-parallel"]) is int and strat["max-parallel"] > 0):
        out.append(f"{where}.strategy.max-parallel: a whole number above 0")
    mx = strat.get("matrix")
    if not isinstance(mx, dict) or not mx:
        out.append(f"{where}.strategy.matrix: a mapping with at least one list of values")
        return {}
    for k, v in mx.items():
        if str(k) in ("include", "exclude") or not isinstance(v, list) or not v:
            out.append(f"{where}.strategy.matrix.{k}: only plain lists of values")
        elif any(_scalar_text(x) is None or not _PLAIN.match(_scalar_text(x)) for x in v):
            out.append(f"{where}.strategy.matrix.{k}: a value that is not plain")
    return {str(k): v for k, v in mx.items() if isinstance(v, list)}


def _new_job_problems(jid, job, cfg: dict, pins: dict) -> list:
    where = f"jobs.{jid}"
    if not isinstance(job, dict):
        return [f"{where}: not a job mapping"]
    out = []
    if not _ID.match(str(jid)) or str(jid).startswith("__") or str(jid).lower() == "verdict":
        out.append(f"{where}: the job id is not allowed")
    extra = sorted(set(map(str, job)) - set(NEW_JOB_KEYS))
    if extra:
        out.append(f"{where}: {', '.join(extra)} (an added job holds only {', '.join(NEW_JOB_KEYS)})")
    if not isinstance(job.get("permissions"), dict):
        out.append(f"{where}: an added job sets its own permissions")
    else:
        out += _permission_problems(job["permissions"], where)
    t = job.get("timeout-minutes")
    if not (type(t) is int and 0 < t <= MAX_TIMEOUT):
        out.append(f"{where}: timeout-minutes 1 to {MAX_TIMEOUT} is needed")
    if not _RUNNER.match(str(job.get("runs-on") or "")) or str(job.get("runs-on")).lower() not in cfg.get("versions_runners", ()):
        out.append(f"{where}: runs-on must be a GitHub-hosted runner listed in harness/versions.yml "
                   f"({', '.join(sorted(cfg.get('versions_runners', ()))) or 'none'})")
    if "if" in job and " ".join(str(job["if"]).split()) not in ALLOWED_IFS:
        out.append(f"{where}: if may only be one of: {'; '.join(sorted(ALLOWED_IFS))}")
    needs = job.get("needs", [])
    if not all(isinstance(n, str) and _ID.match(n) for n in (needs if isinstance(needs, list) else [needs])):
        out.append(f"{where}: needs must name jobs")
    if "name" in job and not _NAME.match(_MATRIX_REF.sub("x", str(job["name"]))):
        out.append(f"{where}: name has characters that are not allowed")
    matrix = _matrix_of(job, where, out)
    steps = job.get("steps")
    if not isinstance(steps, list) or not steps:
        out.append(f"{where}: an added job needs steps")
        steps = []
    for i, s in enumerate(steps):
        out += _new_step_problems(s, f"{where}.steps[{i}]", cfg, pins, True, matrix)
    return out


# ---------------------------------------------------------------- growth of what exists


def _trigger_problems(b: dict, h: dict) -> list:
    out = []
    for name, bc in b.items():
        if name not in h:
            out.append(f"on.{name}: removed")
            continue
        hc = h[name]
        if bc == hc:
            continue
        if name == "schedule":
            if not isinstance(bc, list) or not isinstance(hc, list) or any(x not in hc for x in bc):
                out.append("on.schedule: an existing entry was removed or changed")
            else:
                out += _schedule_problems([x for x in hc if x not in bc])
            continue
        out.append(f"on.{name}: changed (an existing trigger stays as it is; only schedule may gain entries)")
    for name, hc in h.items():
        if name in b:
            continue
        if name not in NEW_TRIGGERS:
            out.append(f"on.{name}: an agent may add only {', '.join(NEW_TRIGGERS)}")
        elif name == "schedule":
            out += _schedule_problems(hc if isinstance(hc, list) else [hc])
        elif hc is not None:
            allowed = TRIGGER_FILTERS.get(name, ())
            if not isinstance(hc, dict) or not set(map(str, hc)) <= set(allowed) \
                    or any(not isinstance(v, list) or any(not isinstance(x, str) or not _PLAIN.match(x) for x in v)
                           for v in hc.values()):
                out.append(f"on.{name}: only lists of plain {', '.join(allowed)}")
            elif any(t not in PR_TYPES for t in hc.get("types") or []):
                out.append(f"on.{name}: types only from {', '.join(sorted(PR_TYPES))}")
    return out


def _cron_ok(cron: str) -> bool:
    """Five fields, each a list of *, n, n-m, with an optional /step, inside its field's range (SEC5-5)."""
    if not _CRON.match(cron):
        return False
    for field_, (lo, hi) in zip(cron.split(" "), _CRON_RANGES):
        for part in field_.split(","):
            rng, _, step = part.partition("/")
            if step and not (step.isdigit() and 1 <= int(step) <= hi):
                return False
            if rng == "*":
                continue
            a, _, b = rng.partition("-")
            if not a.isdigit() or (b and not b.isdigit()):
                return False
            x, y = int(a), int(b or a)
            if not (lo <= x <= y <= hi):
                return False
    return True


def _schedule_problems(entries) -> list:
    return [f"on.schedule: {str(e)[:40]} is not one cron entry with fields in range" for e in entries
            if not (isinstance(e, dict) and set(e) == {"cron"} and isinstance(e["cron"], str) and _cron_ok(e["cron"]))]


def _existing_job_problems(jid, bj, hj, cfg: dict, pins: dict) -> list:
    where = f"jobs.{jid}"
    if not isinstance(bj, dict) or not isinstance(hj, dict):
        return [] if bj == hj else [f"{where}: changed"]
    out = []
    for k in bj:
        if k not in hj:
            out.append(f"{where}.{k}: removed")
    for k in hj:
        if k not in bj:
            out.append(f"{where}.{k}: added to an existing job (only steps at its end and matrix values may be added)")
    added_matrix: dict = {}
    for k in set(bj) & set(hj):
        if bj[k] == hj[k]:
            continue
        if k == "strategy":
            out += _matrix_growth(bj[k], hj[k], where, added_matrix)
        elif k != "steps":
            out.append(f"{where}.{k}: changed")
    matrix = {}
    strat = hj.get("strategy")
    if isinstance(strat, dict) and isinstance(strat.get("matrix"), dict):
        matrix = {str(k): v for k, v in strat["matrix"].items() if isinstance(v, list)}
    bs, hs = bj.get("steps") or [], hj.get("steps") or []
    if not isinstance(bs, list) or not isinstance(hs, list) or len(hs) < len(bs):
        return out + [f"{where}.steps: removed"]
    for i, (x, y) in enumerate(zip(bs, hs)):
        out += _existing_step_problems(x, y, f"{where}.steps[{i}]", cfg, matrix)
    for i, s in enumerate(hs[len(bs):], start=len(bs)):
        out += _new_step_problems(s, f"{where}.steps[{i}]", cfg, pins, False, matrix)
    # New matrix values reach whatever reads them: each use must be an input of a listed action (whose
    # pattern every new value must pass) or a name. Anything else (run:, env:, runs-on:, if:) is refused.
    if added_matrix:
        out += _matrix_use_problems(hj, where, cfg, matrix, added_matrix)
    return out


def _paths_of(v, path=()):
    if isinstance(v, dict):
        for k, x in v.items():
            yield from _paths_of(x, path + (str(k),))
    elif isinstance(v, list):
        for i, x in enumerate(v):
            yield from _paths_of(x, path + (i,))
    elif isinstance(v, str):
        yield path, v


def _matrix_use_problems(job: dict, where: str, cfg: dict, matrix: dict, added: dict) -> list:
    out = []
    names = "|".join(re.escape(n) for n in added)
    use = re.compile(r"\bmatrix\.(" + names + r")\b")
    for path, s in _paths_of({k: v for k, v in job.items() if k != "strategy"}):
        if not use.search(s):
            continue
        at = f"{where}.{'.'.join(map(str, path))}"
        if path and path[-1] == "name":
            continue
        if len(path) == 4 and path[0] == "steps" and path[2] == "with":
            step = job["steps"][path[1]]
            m = _USES.match(str(step.get("uses") or "")) if isinstance(step, dict) else None
            entry = _entry_for(f"{m.group(1)}/{m.group(2)}{m.group(3)}".lower(), cfg) if m else None
            ref = _MATRIX_REF.fullmatch(s.strip())
            if entry is not None and ref:
                out += _input_problems(entry, str(path[3]), s, at.rsplit(".", 1)[0], matrix, added)
                continue
        out.append(f"{at}: reads matrix values that gained values; only an input of an action in {CONFIG_REL} may")
    return out


def _matrix_growth(bs, hs, where: str, added: dict) -> list:
    if not isinstance(bs, dict) or not isinstance(hs, dict) or set(bs) != set(hs):
        return [f"{where}.strategy: changed (only matrix lists may gain values)"]
    out = []
    for k in bs:
        if bs[k] == hs[k]:
            continue
        if k != "matrix" or not isinstance(bs[k], dict) or not isinstance(hs[k], dict) or set(bs[k]) != set(hs[k]):
            out.append(f"{where}.strategy.{k}: changed")
            continue
        for mk in bs[k]:
            bv, hv = bs[k][mk], hs[k][mk]
            if bv == hv:
                continue
            if str(mk) in ("include", "exclude") or not isinstance(bv, list) or not isinstance(hv, list) \
                    or any(x not in hv for x in bv):
                out.append(f"{where}.strategy.matrix.{mk}: changed or a value removed")
                continue
            new = [x for x in hv if x not in bv]
            if any(_scalar_text(x) is None or not _PLAIN.match(_scalar_text(x)) for x in new):
                out.append(f"{where}.strategy.matrix.{mk}: an added value that is not plain")
            added[str(mk)] = new
    return out


def _existing_step_problems(bs, hs, where: str, cfg: dict, matrix: dict) -> list:
    if bs == hs:
        return []
    if not isinstance(bs, dict) or not isinstance(hs, dict) or set(bs) != set(hs):
        return [f"{where}: changed (an existing step may only gain values in a list input)"]
    out = []
    for k in bs:
        if bs[k] == hs[k]:
            continue
        if k != "with" or not isinstance(bs[k], dict) or not isinstance(hs[k], dict) or set(bs[k]) != set(hs[k]):
            out.append(f"{where}.{k}: changed")
            continue
        m = _USES.match(str(bs.get("uses") or ""))
        entry = _entry_for((f"{m.group(1)}/{m.group(2)}{m.group(3)}").lower(), cfg) if m else None
        for ik in bs[k]:
            bv, hv = bs[k][ik], hs[k][ik]
            if bv == hv:
                continue
            if entry is None or ik not in entry["list_inputs"] or "${{" in str(bv) + str(hv):
                out.append(f"{where}.with.{ik}: changed (only a list input of an action in {CONFIG_REL} may gain values)")
                continue
            if _scalar_text(hv) is None or _scalar_text(bv) is None:
                out.append(f"{where}.with.{ik}: not a plain value")
                continue
            # SEC9-1: the new value is read the way the action reads it, and must be well formed whatever it
            # gains; the base value is read leniently (a person may have written it another way).
            ht, problem = list_values(_scalar_text(hv))
            if problem:
                out.append(f"{where}.with.{ik}: {problem}")
                continue
            bt = [t for t in (_JS_TRIM.sub("", x) for x in _scalar_text(bv).split(",")) if t]
            if any(t not in ht for t in bt):
                out.append(f"{where}.with.{ik}: a value was removed")
                continue
            gained = [t for t in ht if t not in bt]
            if not gained:
                out.append(f"{where}.with.{ik}: changed but gains no value (an existing step may only gain values)")
                continue
            out += _input_problems(entry, str(ik), ", ".join(gained), f"{where}.with", matrix)
    return out


# ---------------------------------------------------------------- the rule


def _comment_problems(lines: list, pins: dict) -> list:
    """Each added `uses:` line carries the `# vX.Y.Z` comment HX-VERSIONS reads, the one the base commit
    uses for the same commit (any `v...` when the base has none for it)."""
    out = []
    for line in lines:
        if not re.match(r"^\s*(-\s+)?uses:", line):
            continue
        m = _PIN_IN_TEXT.search(line)
        if not m:
            continue          # not a pinned action: the step check names it
        known = pins.get(m.group(1).lower(), {}).get(m.group(2), set())
        c = m.group(3) or ""
        if not re.fullmatch(r"v\d[0-9A-Za-z.+-]{0,30}", c) or (known and c not in known):
            want = " or ".join(sorted(known)) if known else "vX.Y.Z"
            out.append(f"{line.strip()[:70]}: needs the version comment '# {want}' after the pin")
    return out


def _added_lines(base_text: str | None, head_text: str) -> list:
    if base_text is None:
        return head_text.split("\n")
    sm = difflib.SequenceMatcher(None, base_text.split("\n"), head_text.split("\n"), autojunk=False)
    hl = head_text.split("\n")
    return [line for tag, _i1, _i2, j1, j2 in sm.get_opcodes() if tag in ("replace", "insert") for line in hl[j1:j2]]


def _norm(name) -> str:
    return " ".join(str(name).split()).lower()


def names_in_use(root, skip: str = "") -> tuple:
    """({workflow names}, {check names of jobs: name, or the id when there is none}) of the workflows
    in root's .github/workflows other than skip, normalised (SEC5-6)."""
    wfs, jobs = set(), set()
    d = Path(root) / WORKFLOWS_DIR if root is not None else None
    if d is None or not d.is_dir() or d.is_symlink():
        return wfs, jobs
    for f in sorted(d.iterdir()):
        if f.suffix not in (".yml", ".yaml") or not f.is_file() or f.is_symlink() or f.name == PurePosixPath(skip).name:
            continue
        try:
            doc = yaml.safe_load(f.read_bytes().decode("utf-8", "replace"))
        except yaml.YAMLError:
            continue
        if not isinstance(doc, dict):
            continue
        if doc.get("name"):
            wfs.add(_norm(doc["name"]))
        for jid, job in (doc.get("jobs") or {}).items() if isinstance(doc.get("jobs"), dict) else ():
            jobs.add(_norm(job.get("name") if isinstance(job, dict) and job.get("name") else jid))
    return wfs, jobs


def _validity_problems(h: dict, bj: dict) -> list:
    """What GitHub would refuse in the file as a whole (SEC5-5): such a file does not start at all, so
    an addition GitHub refuses removes every existing scan of the file without removing a line."""
    out = []
    if "on" in h and True in h:
        out.append("top level: both a quoted 'on' and a plain on key (GitHub reads one, the rule the other)")
    hj = h.get("jobs") if isinstance(h.get("jobs"), dict) else {}
    seen: dict = {}
    for jid in hj:
        k = str(jid).lower()
        if k in seen:
            out.append(f"jobs.{jid}: the job id {seen[k]} already exists (job ids ignore case)")
        seen.setdefault(k, str(jid))
    for jid, job in hj.items():
        if not isinstance(job, dict):
            continue
        ids = [str(st["id"]).lower() for st in job.get("steps") or [] if isinstance(st, dict) and "id" in st]
        dup = sorted({i for i in ids if ids.count(i) > 1})
        if dup:
            out.append(f"jobs.{jid}: step id {dup[0]} is used twice (step ids ignore case)")
        if jid in bj:
            continue
        needs = job.get("needs", [])
        if isinstance(needs, list) and len(set(map(str, needs))) != len(needs):
            out.append(f"jobs.{jid}: needs names the same job twice")
        for n in needs if isinstance(needs, list) else [needs]:
            if str(n) not in hj or str(n) == str(jid):
                out.append(f"jobs.{jid}: needs {str(n)[:40]}, which is not another job of this file")
    graph = {str(j): [str(n) for n in (v.get("needs") if isinstance(v.get("needs"), list) else [v.get("needs")])
                      if n is not None] for j, v in hj.items() if isinstance(v, dict)}
    state: dict = {}

    def cyc(n) -> bool:
        if state.get(n) == 1:
            return True
        if state.get(n) == 2 or n not in graph:
            return False
        state[n] = 1
        if any(cyc(m) for m in graph[n]):
            return True
        state[n] = 2
        return False
    if any(cyc(j) for j in graph):
        out.append("jobs: the needs of the jobs form a cycle")
    return out


def _name_problems(h: dict, b: dict | None, rel: str, ref_root) -> list:
    """SEC5-6: an added workflow or job may not carry a reserved check name or one a base workflow uses."""
    wfs, jobs = names_in_use(ref_root, rel)
    out = []
    if b is None and h.get("name") and (_norm(h["name"]) in wfs or _norm(h["name"]) in RESERVED_CHECK_NAMES):
        out.append(f"top level: the workflow name {str(h['name'])[:60]!r} is reserved or already used by another workflow")
    bj = (b or {}).get("jobs") or {}
    in_file: set = set()
    for jid, j in bj.items() if isinstance(bj, dict) else ():
        in_file |= _rendered_names(jid, j)
    added: set = set()
    for jid, job in (h.get("jobs") or {}).items() if isinstance(h.get("jobs"), dict) else ():
        if jid in bj or not isinstance(job, dict):
            continue
        raw = str(job.get("name") or jid)
        if "${{" in raw and not _SCAN_NAME.match(raw):
            out.append(f"jobs.{jid}: the job name {raw[:60]!r} holds an expression; an added job's name is plain text "
                       "or '<text> (${{ matrix.language }})' / '<text> ${{ matrix.language }}'")
            continue
        names = _rendered_names(jid, job)
        if names & (RESERVED_CHECK_NAMES | jobs | in_file | added):
            out.append(f"jobs.{jid}: the check name {raw[:60]!r} is reserved or already used by a job")
        added |= names
    return out


# SEC6-4: the one expression an added job's name may hold, so every check name it renders is known.
_SCAN_NAME = re.compile(r"^([^$]{1,60}) (\(?)\$\{\{ matrix\.language \}\}(\)?)$")


def _rendered_names(jid, job) -> set:
    """The check names a job shows (normalised): its name, or each name its matrix renders for the
    fixed form '<text> (${{ matrix.language }})'."""
    if not isinstance(job, dict):
        return {_norm(jid)}
    raw = str(job.get("name") or jid)
    m = _SCAN_NAME.match(raw)
    strat = job.get("strategy") if isinstance(job.get("strategy"), dict) else {}
    mx = strat.get("matrix") if isinstance(strat.get("matrix"), dict) else {}
    langs = mx.get("language") if isinstance(mx.get("language"), list) else []
    if m and langs:
        return {_norm(f"{m.group(1)} {m.group(2)}{x}{m.group(3)}") for x in langs} | {_norm(raw)}
    lists = [v for v in mx.values() if isinstance(v, list) and v] if "${{" not in raw else []
    if lists and len(lists) == len(mx):
        # GitHub names each matrix job of a job with a plain name "<name> (<value>, <value>)"
        return {_norm(f"{raw} ({', '.join(str(x) for x in combo)})") for combo in itertools.product(*lists)} | {_norm(raw)}
    return {_norm(raw)}


def problems(base_text: str | None, head_text: str | None, rel: str, plan_paths=(), ref_root=None,
             head_executable: bool = False, actions_file: Path | None = None) -> list:
    """Why this change to a workflow is not an additive change an agent may make ([] when it is).
    base_text None: the file is new. ref_root: a tree with the base commit's .github/workflows (the
    pins and the names in use). The category, go-ahead, repo and kind checks are botpr's."""
    rel = str(rel or "")
    if not _PATH.match(rel):
        return [f"an agent adds or extends only a workflow directly in {WORKFLOWS_DIR}/ with a lower-case name "
                "(letters, digits, hyphens; .yml or .yaml)"]
    if rel not in {str(p) for p in plan_paths or () if not any(c in str(p) for c in "*?[")}:
        return ["the task's May change line does not name this workflow (exactly, not by a pattern)"]
    if head_text is None:
        return ["a workflow may not be deleted"]
    why = locked_by_name(rel)
    if why:
        return [f"never agent-editable: {why}"]
    if base_text is not None:
        why = locked_by_content(base_text)
        if why:
            return [f"never agent-editable: {why}"]
    else:
        stem = PurePosixPath(rel).stem.lower()
        twin = [n for n in _workflow_names(ref_root) if PurePosixPath(n).stem.lower() == stem and n != PurePosixPath(rel).name]
        if twin:
            return [f"a workflow named {twin[0]} already exists: extend that file"]
    if head_executable:
        return ["the workflow file is executable (mode 100755)"]
    try:
        cfg = load_actions(actions_file)
        cfg["versions_actions"], cfg["versions_runners"] = listed_in_versions()
        h = parse(head_text)
        b = parse(base_text) if base_text is not None else None
    except Refused as exc:
        return [f"the workflow cannot be read in one safe way: {exc}"]
    bad = [line for line in _added_lines(base_text, head_text) if any(not (" " <= c <= "~") for c in line)]
    if bad:
        return [f"an added line has a character outside printable ASCII: {bad[0][:60]!r}"]
    why = locked_by_content(head_text)
    if why:
        return [f"the change makes it a workflow agents may not hold: {why}"]
    pins = known_pins(ref_root, cfg)
    out: list = []
    if b is None:
        extra = sorted(set(map(str, h)) - set(NEW_FILE_TOP) - {"True"})
        if extra:
            out.append(f"top level: {', '.join(extra)} (a new workflow holds only {', '.join(NEW_FILE_TOP)})")
        if h.get("permissions", None) != {}:
            out.append("top level: permissions must be {} (each job sets its own)")
        if "name" in h and not _NAME.match(str(h["name"])):
            out.append("top level: name has characters that are not allowed")
        out += _trigger_problems({}, triggers(h))
        bj: dict = {}
    else:
        for k in b:
            if k not in h:
                out.append(f"top level: {k} removed")
        for k in h:
            if k in ("on", True, "jobs"):
                continue
            if k not in b:
                out.append(f"top level: {k} added")
            elif b[k] != h[k]:
                out.append(f"top level: {k} changed")
        out += _trigger_problems(triggers(b), triggers(h))
        bj = b.get("jobs") or {}
        if not isinstance(bj, dict):
            return ["jobs is not a mapping"]
    if not triggers(h):
        out.append("on: no trigger")
    hj = h.get("jobs")
    if not isinstance(hj, dict) or not hj:
        return out + ["jobs: none"]
    for jid in bj:
        if jid not in hj:
            out.append(f"jobs.{jid}: removed")
    for jid, job in hj.items():
        if jid in bj:
            out += _existing_job_problems(jid, bj[jid], job, cfg, pins)
        else:
            out += _new_job_problems(jid, job, cfg, pins)
            out += _expr_problems(job, f"jobs.{jid}")
    new_on = {k: v for k, v in triggers(h).items() if b is None or k not in triggers(b) or triggers(b)[k] != v}
    out += _expr_problems(new_on, "on")
    if any(re.search(r"\bsecrets\b", line) for line in _added_lines(base_text, head_text)):
        out.append("an added line names secrets")
    out += _comment_problems(_added_lines(base_text, head_text), pins)
    out += _validity_problems(h, bj if isinstance(bj, dict) else {})
    out += _name_problems(h, b, rel, ref_root)
    if not out:
        from . import guards
        res = guards.workflow_hardening({rel: head_text})
        if res.status != "PASS":
            out.append(f"WF-01 would fail: {res.detail[:200]}")
    return list(dict.fromkeys(out))


# ---------------------------------------------------------------- the coverage detector's route


def scan_route(gap, cat: str, repo_root, is_harness_repo: bool, editable_kinds=()) -> list:
    """detect_coverage.AGENT_FIX_ROUTES: a code scanning gap in the harness repo that an action of the
    list can read (the capability table names a tool whose action is listed, and a base workflow pins
    it) becomes a normal task: May change SCAN_WORKFLOW, the agent-added registry (its new entry starts the
    job's alerts as block-new, D14) and the CHANGELOG. [] when it does not apply."""
    if not is_harness_repo or KIND not in tuple(editable_kinds or ()) or cat not in ("harness-fix", "new-gate") \
            or repo_root is None or gap.needs != "code-scanning" or gap.area not in ("language", "files") or not gap.tools:
        return []
    try:
        cfg = load_actions()
        from . import coverage
        caps = coverage.load_capabilities(HARNESS_HOME)
    except Exception:  # noqa: BLE001 - unreadable: no route (the person route stays)
        return []
    pins = known_pins(repo_root, cfg)
    lang = str(gap.item).rpartition(":")[2] if gap.area == "files" else str(gap.item)
    readable = False
    for tool in gap.tools:
        t = caps.tools.get(tool) or {}
        uses = str((t.get("match") or {}).get("uses") or "").lower()
        entry = _entry_for(uses, cfg) if uses.count("/") >= 1 else None
        if entry is None or not pins.get("/".join(uses.split("/")[:2])):
            continue
        # A value of the tool's setting that covers the language and that the list allows for it.
        setting = str((t.get("setting") or {}).get("input") or "")
        rx = entry["inputs"].get(setting)
        ids = [v for v, cov in (t.get("values") or {}).items() if lang in ((cov or {}).get("languages") or [])]
        if rx is not None and any(rx.fullmatch(str(v)) for v in ids):
            readable = True
            break
    if not readable:
        return []
    p = Path(repo_root) / SCAN_WORKFLOW
    if p.is_symlink() or (p.exists() and not p.is_file()):
        return []
    if p.is_file():
        text = p.read_bytes().decode("utf-8", "replace")
        if locked_by_content(text) or problems(text, text, SCAN_WORKFLOW, (SCAN_WORKFLOW,), repo_root):
            return []
    return [SCAN_WORKFLOW, "harness/config/agent-added.yml", "harness/CHANGELOG.md"]
