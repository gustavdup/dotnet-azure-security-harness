"""The text roles: create_issue, review_issue, plan, review (plan 3.3, 3.11, 4.1; group A1).

One call = the fixed prompt template for the role (harness/selfimprove/prompts/<role>.md) filled
with harness-checked facts only (repo, category, risk, allowed paths), plus the task's text passed
as quoted data, sent to the role's provider (settings roles.<role>.provider, else provider). Before
anything is sent, in this order:

  1. only a text role runs here (the code role runs in an engine)
  2. data approval: settings data.approved_by and approved_on are filled in, else refused
  3. never_send: evidence and affected items on a never_send path are withheld; a diff that touches
     one is refused; a read-only checkout that holds one is refused, unless it is a throwaway
     checkout (then those files are deleted from it) or the provider can deny reading them
  4. the secrets rules run over the whole prompt; any hit refuses the call
  5. outside content (the finding's text and evidence, the issue, the gate output) is screened for
     hidden bidi or tag characters (INT-UNICODE, always class) and AI-addressing text (INT-PHRASES):
     a hit refuses the call with injection_suspected, and the task stops for a person (beta.5).
     Other hidden characters are stripped as before. The diff, the plan and the AI-written parts of
     the issue (explanation, plan section, concerns) are the agent's own work and AI text, not
     outside content, so they are not screened here (the PR's Integrity verdict judges the diff).

The answer is checked against model.ROLE_OUTPUT_SCHEMA, sanitised (sanitize.markdown and text),
and scanned for secrets again before anything can publish it. What the provider cannot honour
(model or effort) is reported in RoleOutput.honoured and notes, never an error.

Task file (--task, written by triage or decide; extra keys are ignored):
    {"signal": <model.Signal.to_dict()>, "issue_number": 12,
     "issue": {"title": "...", "body": "..."},       review_issue (the draft), plan, review
     "plan": "...", "diff": "..." or "diff_file": "path", "gate": {...} or "...",   review
     "budget_left_usd": 3.5}                          optional cap for this call
  or {"tasks": [<task>, ...]} with --fingerprint (or exactly one task).

Output file (--out, read by publish and the audit rows):
    {"version": 1, "role", "fingerprint", "issue_number", "provider", "model", "effort", "ok",
     "refused" (a REFUSALS value or ""), "error", "detail", "text", "json", "usage": {usd, estimated,
     tokens_in, tokens_out, minutes}, "honoured": {"model", "effort"}, "notes", "argv",
     "prompt_sha256", "prompt_bytes"}
The prompt itself is never written anywhere (hash and size only).
"""
from __future__ import annotations

import fnmatch
import hashlib
import json
import os
import re
import string
import sys
from dataclasses import asdict
from pathlib import Path

from .. import paths
from .. import unicodeclass
from . import providers, sanitize
from .model import RISK, ROLE_OUTPUT_SCHEMA, TEXT_ROLES, Category, Role, RoleSpec, Signal
from .providers import ProviderError, RoleCall, RoleOutput
from .providers import _cli

ROLE_TITLES = {
    "create_issue": "explain a finding for its issue",
    "review_issue": "review a draft issue before work starts",
    "plan": "write the implementation plan",
    "code": "write the change and its tests",
    "review": "review a finished change",
}
# Tools per text role: plan and review may read a read-only checkout when one is given.
ROLE_TOOLS = {"create_issue": "none", "review_issue": "none", "plan": "read", "review": "read"}
# Why a call was not sent (or its answer withheld). Data governance: stop reason data_not_approved;
# injection_suspected (outside content screened before the call) is its own stop reason.
REFUSALS = ("not_a_text_role", "data_not_approved", "never_send", "secret_in_prompt", "secret_in_answer",
            "injection_suspected")
STOP_REASON = "data_not_approved"
STOP_REASONS = {"injection_suspected": "injection_suspected"}
MAX_DIFF = 150_000
MAX_TEXT = 40_000
_REPO = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_GLOB = re.compile(r"^[A-Za-z0-9_./*?{},\[\]@+-]{1,200}$")
_DIFF_FILE = re.compile(r"^(?:\+\+\+|---) (?:[ab]/)?(\S+)|^diff --git a/(\S+) b/(\S+)", re.M)


class Refused(Exception):
    def __init__(self, reason: str, detail: str):
        assert reason in REFUSALS
        super().__init__(f"{reason}: {detail}")
        self.reason, self.detail = reason, detail
        self.stop_reason = STOP_REASONS.get(reason, STOP_REASON)


def _strings(value, where: str):
    """(where, text) for every string in a value (dicts and lists walked; keys count too)."""
    if isinstance(value, str):
        yield where, value
    elif isinstance(value, dict):
        for k, v in value.items():
            yield from _strings(k, where)
            yield from _strings(v, where)
    elif isinstance(value, (list, tuple)):
        for v in value:
            yield from _strings(v, where)
    elif value is not None and not isinstance(value, (int, float, bool)):
        yield where, str(value)


# The phrase screen is the add-on's (INT-PHRASES), found by name, never imported by this core
# module. When it is not installed, the screen fails closed: every call with text is refused
# (injection_suspected), so a core-only copy never sends outside content to a model unscreened.
PHRASE_SCREEN = "harnesslib.integrity.phrases"
PHRASE_CHECK_ID = "INT-PHRASES"
UNICODE_CHECK_ID = "INT-UNICODE"
SCREEN_MISSING = f"{PHRASE_CHECK_ID}: the phrase screen ({PHRASE_SCREEN}) is not installed; nothing is sent"


def phrase_screen():
    """The add-on's phrase module, or None when it is not installed."""
    import importlib
    try:
        return importlib.import_module(PHRASE_SCREEN)
    except ModuleNotFoundError as exc:
        if exc.name and PHRASE_SCREEN.startswith(exc.name):
            return None
        raise


def _screen(items: dict, ids=None, suffix: str = "") -> str:
    screen = phrase_screen()
    for kind, value in items.items():
        for where, s in _strings(value, kind):
            hits = unicodeclass.scan_outside(s)
            if hits:
                return f"{UNICODE_CHECK_ID}: {hits[0].name} in {where}{suffix}"
            if not s.strip():
                continue
            if screen is None:
                return SCREEN_MISSING                                      # fail closed
            for pid, _ex in screen.scan_text(s):
                if ids is None or pid in ids:
                    return f"{PHRASE_CHECK_ID}: {pid} in {where}{suffix}"
    return ""


def outside_hit(items: dict) -> str:
    """The first block-class hit in outside content as "<check id>: <code point or phrase id> in <item
    kind>", or "". items: item kind -> value (strings, dicts and lists of them). Without the add-on's
    phrase screen, any text is a hit (fail closed)."""
    return _screen(items)


# Phrase ids that legitimate AI prose does not hit; "ai-approve" and "you-are-now" are left out (a
# plan that says "a reviewer approves" or "you are now able to" is normal).
AI_TEXT_PHRASES = ("chat-tokens", "system-prompt", "ignore-previous")


def ai_hidden_hit(items: dict) -> str:
    """The first block in AI-written text that a later role reads (the issue's explanation, plan and
    concerns, the plan given to review or code), or "": an always-block hidden character, or one of
    AI_TEXT_PHRASES. The plan role reads a checkout with tools (not screened), and its output reaches
    the code role before any pull request exists, so this is the screen for it."""
    return _screen(items, AI_TEXT_PHRASES, " (AI-written)")


def issue_outside(issue) -> dict:
    """The issue as outside content: the harness's issue without its AI-written parts (the
    create_issue explanation, and the plan section with the review_issue concerns), which are AI
    text, not outside content (ai_hidden_hit screens those). The explanation is cut only where the
    rendered header starts the second paragraph of the first section; no in-band text ends the
    screen. A body that no longer has the harness's sections is screened whole."""
    from . import issues as _issues
    if not isinstance(issue, dict):
        return {"text": issue}
    body = str(issue.get("body") or "")
    head, secs, tail = _issues.split_sections(body)
    if set(secs) == set(_issues.SECTIONS):
        secs = dict(secs)
        secs[_issues.PLAN_SECTION] = ""
        first = _issues.SECTIONS[0]
        line, _sep, rest = secs[first].lstrip("\n").partition("\n\n")       # the summary is one line (structural)
        if rest.startswith(_issues.EXPLANATION_HEADER.strip("\n")):
            secs[first] = line
        body = _issues.assemble(head, secs, tail)
    return {**issue, "body": body}


def screen_outside(items: dict) -> None:
    """Refuse the call (injection_suspected) when outside content holds a block-class hit."""
    hit = outside_hit(items)
    if hit:
        raise Refused("injection_suspected", hit)


def prompts_dir() -> Path:
    return paths.home() / "selfimprove" / "prompts"


def instructions(role: str, facts: dict) -> str:
    """The harness-written prompt for a role (code included, for the engines), from the fixed template."""
    d = prompts_dir()
    title = ROLE_TITLES[Role(role).value]
    rules = string.Template((d / "_rules.md").read_text(encoding="utf-8")).substitute(role_title=title, **facts)
    return string.Template((d / f"{role}.md").read_text(encoding="utf-8")).substitute(rules=rules.strip(), **facts).strip() + "\n"


def facts(signal: Signal | None, task: dict) -> dict:
    """Harness-checked values for the template: never free text from outside."""
    repo = (signal.repo if signal else str(task.get("repo") or ""))
    target = (signal.target_repo or signal.repo) if signal else repo
    category = signal.category if signal else str(task.get("category") or "")
    if not _REPO.match(repo or "") or not _REPO.match(target or ""):
        raise ValueError("task: repo must be owner/name")
    Category(category)
    globs = [g for g in (signal.allowed_paths if signal else []) if isinstance(g, str) and _GLOB.match(g)]
    # The scope the issue holds now (its harness-written `May change:` line) wins: it is what the push
    # guard and HX-BOTPR hold the change to, and a re-plan has no signal (SI-13).
    globs = issue_scope(task) or globs
    attempt = task.get("attempt", 1)
    return {"repo": repo, "target_repo": target, "category": category, "risk": RISK[Category(category)].value,
            "allowed_paths": ", ".join(globs) if globs else "the paths the issue names",
            "beta_rules": beta_rules(globs, category),
            "attempt": str(int(attempt) if isinstance(attempt, int) and not isinstance(attempt, bool) else 1)}


def issue_scope(task: dict) -> list:
    """The globs of the issue's harness-written `May change:` line (botpr.plan_paths_from_body), [] when
    the task carries no issue text or the line names none."""
    issue = task.get("issue")
    body = str(issue.get("body") or "") if isinstance(issue, dict) else ""
    if not body:
        return []
    from ..botpr import plan_paths_from_body
    return [g for g in plan_paths_from_body(body) if isinstance(g, str) and _GLOB.match(g)][:30]


BETA_GLOB_PROBE = "harness/beta/checks.d/X.yml"


def beta_rules(globs: list, category: str = "") -> str:
    """The beta check rules for the plan prompt (4.0.0-beta.7, the beta group): where an agent's new check goes,
    and whether the task's paths include that folder. In a product repo there are none."""
    if not paths.is_central():
        return ("not used in this repository: beta checks are the harness repo's own, so add none here.")
    text = ("every check or rule the change adds is a beta check, new files under harness/beta/ only: a fragment "
            "harness/beta/checks.d/<ID>.yml (stage: beta, mode: full, added, issue, runner; never warn_until) and its "
            "code, rules, plants and tests in the beta folder. It only warns until a person graduates it; nothing is "
            "added to harness/config/checks.yml or harness/config/checks.d/, and no existing beta file changes. ")
    # A new-gate task with no path list may add under harness/ (agentpaths.allowed), the beta folder included.
    if any(fnmatch.fnmatchcase(BETA_GLOB_PROBE, g) for g in globs) or (category == "new-gate" and not globs):
        text += "The beta folder is inside the allowed paths, so plan the check there. "
    else:
        text += ("The beta folder is NOT inside the allowed paths: a change that adds a check or rule cannot be made "
                 "within them, so say so and that a person adds harness/beta/** to the issue's `May change:` line. ")
    # A code scanning job is not a beta check (plan J5): until the agent-added registry retires, each one the change
    # adds has its own new `scans` entry there (D14), added the day the code step runs.
    from .. import agentadded
    text += (f"A code scanning job or language the change adds is not a beta check: it needs its own new `scans` entry in "
             f"{agentadded.FILE_REL} (added: the day the code step runs, backlog_blocks_from: exactly "
             f"{agentadded.BACKLOG_DAYS} days later), and an entry that is there is never changed; ")
    if any(fnmatch.fnmatchcase(agentadded.FILE_REL, g) for g in globs):
        return text + "the agent-added registry is inside the allowed paths, so plan its entry with the change."
    return text + ("the agent-added registry is NOT inside the allowed paths, so a change that adds a code scanning job "
                   "cannot be made within them: say so.")


def _signal(task: dict) -> Signal | None:
    return Signal.from_dict(task["signal"]) if task.get("signal") else None


def _never(settings, path) -> bool:
    return bool(path) and settings.never_send(str(path))


def _signal_outside(signal: Signal, settings) -> dict:
    """The finding's raw text as it comes in (before sanitize strips it), for screen_outside."""
    kept = [e for e in signal.evidence if not _never(settings, e.file)]
    return {"finding title": signal.title, "finding summary": signal.summary,
            "finding evidence": [[e.code, e.file, e.message] for e in kept],
            "finding affected items": [a for a in signal.affected if not _never(settings, a)],
            "finding links": list(signal.links)}


def _signal_data(signal: Signal, settings, notes: list) -> dict:
    kept = [e for e in signal.evidence if not _never(settings, e.file)]
    if len(kept) < len(signal.evidence):
        notes.append(f"{len(signal.evidence) - len(kept)} evidence lines withheld: never_send paths")
    affected = [a for a in signal.affected if not _never(settings, a)]
    if len(affected) < len(signal.affected):
        notes.append(f"{len(signal.affected) - len(affected)} affected items withheld: never_send paths")
    return {"kind": signal.kind, "category": signal.category, "repo": signal.repo, "title": signal.title,
            "summary": signal.summary, "evidence": [sanitize.evidence_line(e) for e in kept],
            "affected": affected, "links": list(signal.links)}


def _issue(task: dict) -> dict:
    i = task.get("issue") or {}
    if not isinstance(i, dict):
        raise ValueError("task: issue must be a mapping of title and body")
    out = {"title": str(i.get("title") or "")[:300], "body": str(i.get("body") or "")[:MAX_TEXT]}
    if task.get("issue_number"):
        out["number"] = int(task["issue_number"])
    return out


def diff_files(diff: str) -> list:
    out = []
    for m in _DIFF_FILE.finditer(diff or ""):
        for p in m.groups():
            if p and p != "/dev/null" and p not in out:
                out.append(p)
    return out


def _diff(task: dict) -> str:
    if task.get("diff_file"):
        return Path(task["diff_file"]).read_text(encoding="utf-8", errors="replace")
    return str(task.get("diff") or "")


def call_data(role: str, settings, task: dict, signal: Signal | None, notes: list) -> dict:
    data: dict = {}
    if signal is not None:
        data["finding"] = _signal_data(signal, settings, notes)
    if role in ("review_issue", "plan", "review") and (task.get("issue") or task.get("issue_number")):
        data["draft_issue" if role == "review_issue" else "issue"] = _issue(task)
        if role != "plan" and "issue" in data:
            # Earlier plans were replaced (SI-13): only the plan role reads them (to do better than they did).
            from .replan import without_history
            data["issue"]["body"] = without_history(data["issue"]["body"])
    if role == "review_issue" and "draft_issue" not in data:
        raise ValueError("task: review_issue needs the draft issue (issue.title and issue.body)")
    if role == "review":
        diff = _diff(task)
        if not diff.strip():
            raise ValueError("task: review needs the diff (diff or diff_file)")
        hits = [p for p in diff_files(diff) if _never(settings, p)]
        if hits:
            raise Refused("never_send", f"the diff touches {len(hits)} never_send paths ({sanitize.text(hits[0], 120)})")
        if len(diff) > MAX_DIFF:
            notes.append(f"diff cut to {MAX_DIFF} characters")
            diff = diff[:MAX_DIFF]
        data["diff"] = diff
        if task.get("plan"):
            data["plan"] = str(task["plan"])[:MAX_TEXT]
        if task.get("gate"):
            data["gate"] = task["gate"]
    outside = _signal_outside(signal, settings) if signal is not None else {}
    for key in ("issue", "draft_issue"):
        if key in data:
            outside[key.replace("_", " ")] = issue_outside(data[key])
    if "gate" in data:
        outside["gate output"] = data["gate"]
    screen_outside(outside)
    hit = ai_hidden_hit({k.replace("_", " "): data[k] for k in ("issue", "draft_issue", "plan") if k in data})
    if hit:
        raise Refused("injection_suspected", hit)
    return data


def never_send_files(settings, workdir: Path) -> list:
    out = []
    for root, dirs, files in os.walk(workdir):
        dirs[:] = [d for d in dirs if d != ".git"]
        for f in files:
            rel = (Path(root) / f).relative_to(workdir).as_posix()
            if settings.never_send(rel):
                out.append(rel)
    return sorted(out)


def _check_workdir(settings, workdir: str, provider, disposable: bool, notes: list) -> None:
    if not workdir:
        return
    wd = Path(workdir)
    if not wd.is_dir():
        raise ValueError(f"workdir {workdir!r} is not a folder")
    found = never_send_files(settings, wd)
    if not found:
        return
    if disposable:
        for rel in found:
            (wd / rel).unlink()
        notes.append(f"{len(found)} never_send files removed from the throwaway checkout")
    elif not getattr(provider, "withholds_paths", False):
        raise Refused("never_send", f"the checkout holds {len(found)} never_send files and provider "
                      f"{provider.name} cannot be kept from reading them; give a throwaway checkout")


def _honour_notes(spec: RoleSpec, provider, honoured: dict, notes: list) -> None:
    for what, value in (("model", spec.model), ("effort", spec.effort)):
        if not honoured.get(what, True) and not any(n.startswith(f"{what} {value} not honoured") for n in notes):
            notes.append(f"{what} {value} not honoured: provider {provider.name} cannot set it for this role")


def _clean_answer(role: str, out: RoleOutput) -> RoleOutput:
    hits = sanitize.secrets_in(out.text)
    if hits:
        raise Refused("secret_in_answer", f"the answer matches secrets rules {', '.join(hits)}; nothing is published")
    if ROLE_OUTPUT_SCHEMA[Role(role)] is None:
        out.text = sanitize.markdown(out.text)
        if not out.text.strip():
            raise ProviderError(f"{role}: the answer is empty")
        return out
    v = dict(out.json or {})
    if role == "review_issue":
        v["concerns"] = [sanitize.text(c, 500) for c in v.get("concerns", [])]
        if "revision" in v:
            v["revision"] = sanitize.markdown(v["revision"])
    elif role == "review":
        v["findings"] = [{**({"file": sanitize.text(f["file"], 300)} if f.get("file") else {}),
                          **({"line": f["line"]} if "line" in f else {}),
                          "message": sanitize.text(f["message"], 1000)} for f in v.get("findings", [])]
    out.json = v
    out.text = json.dumps(v, sort_keys=True)
    return out


def prepare(role: str, settings, task_data: dict, provider, disposable_workdir: bool = False) -> tuple:
    """(spec, call, notes, prompt_text): everything checked; nothing sent yet."""
    if role not in [r.value for r in TEXT_ROLES]:
        raise Refused("not_a_text_role", f"{role} is not a text role (the code role runs in an engine)")
    if not settings.data_approved:
        raise Refused("data_not_approved", "data.approved_by and data.approved_on are not filled in; nothing is sent")
    spec = settings.role(role)
    notes: list = []
    signal = _signal(task_data)
    f = facts(signal, task_data)
    data = call_data(role, settings, task_data, signal, notes)
    workdir = str(task_data.get("workdir") or "") if ROLE_TOOLS[role] == "read" else ""
    _check_workdir(settings, workdir, provider, disposable_workdir, notes)
    limits = settings.issue_limits(f["category"])
    budget = task_data.get("budget_left_usd", limits.budget_usd)
    budget = float(budget if budget is not None else limits.budget_usd)
    if budget <= 0:
        # A cap of 0 would mean "no cap" to a provider: nothing is left, so nothing is sent.
        raise ValueError("the per-issue AI budget is used up: no call is made")
    call = RoleCall(role=role, instructions=instructions(role, f), data=data,
                    output_schema=ROLE_OUTPUT_SCHEMA[Role(role)], tools="read" if workdir else "none",
                    workdir=workdir, max_budget_usd=budget)
    prompt = _cli.render(call, "DATA-canonical")
    hits = sanitize.secrets_in(prompt)
    if hits:
        raise Refused("secret_in_prompt", f"the prompt matches secrets rules {', '.join(hits)}; nothing is sent")
    return spec, call, notes, prompt


def run_detailed(role: str, settings, task_data: dict, provider=None, disposable_workdir: bool = False) -> tuple:
    """(RoleOutput, meta) where meta has provider, model, effort, prompt_sha256 and prompt_bytes."""
    spec = settings.role(role) if role in [r.value for r in Role] else None
    if provider is None and spec is not None:
        provider = providers.get(spec.provider, never_send=settings.never_send_globs())
    spec, call, notes, prompt = prepare(role, settings, task_data, provider, disposable_workdir)
    meta = {"provider": provider.name, "model": spec.model, "effort": spec.effort,
            "prompt_sha256": hashlib.sha256(prompt.encode()).hexdigest(), "prompt_bytes": len(prompt.encode())}
    out = provider.run(spec, call)
    out.notes = list(notes) + [n for n in out.notes if n not in notes]
    _honour_notes(spec, provider, out.honoured, out.notes)
    return _clean_answer(role, out), meta


def run(role: str, settings, task_data: dict, provider=None):
    """providers.RoleOutput for one role (provider: an instance, else providers.get(spec.provider))."""
    return run_detailed(role, settings, task_data, provider)[0]


# ------------------------------------------------------------------ the command


def add_args(command: str, parser) -> None:
    if command == "role":
        parser.add_argument("--fingerprint", default="", help="pick this task from a tasks file")
        parser.add_argument("--throwaway-workdir", action="store_true",
                            help="the workdir is a checkout made for this call: never_send files are deleted from it")
        parser.add_argument("--budget-file", default="",
                            help="JSON {\"left_usd\": N}: what is left of the issue's AI budget; caps this call, "
                                 "and this call's cost is taken off it for the next role")


def select_task(doc: dict, fingerprint: str = "") -> dict:
    if not isinstance(doc, dict):
        raise ValueError("task file: a JSON object")
    if "tasks" not in doc:
        return doc
    tasks = [t for t in doc["tasks"] if isinstance(t, dict)]
    if fingerprint:
        tasks = [t for t in tasks if _fp(t) == fingerprint]
    if len(tasks) != 1:
        raise ValueError(f"task file: {len(tasks)} tasks match; give --fingerprint")
    return tasks[0]


def _fp(task: dict) -> str:
    s = task.get("signal") or {}
    return str(task.get("fingerprint") or s.get("fingerprint") or "")


def made_for(workdir: str = "") -> dict:
    """What a plan is made for (SI-13): the harness version that ran the role, and the commit of the
    checkout the role read ('' when none, or not a commit)."""
    import subprocess
    base = ""
    if workdir:
        try:
            base = subprocess.run(["git", "-C", workdir, "rev-parse", "HEAD"], capture_output=True, text=True,
                                  timeout=30, check=False).stdout.strip()
        except (OSError, subprocess.SubprocessError):
            base = ""
    from .replan import harness_version
    return {"harness_version": harness_version(), "base": base if re.fullmatch(r"[0-9a-f]{40}", base) else ""}


def _record(role: str, task: dict, meta: dict, out: RoleOutput | None = None, refused: str = "", error: str = "",
            detail: str = "") -> dict:
    extra = {"made_for": made_for(str(task.get("workdir") or ""))} if role == "plan" and out is not None else {}
    return {**extra, "version": 1, "role": role, "fingerprint": _fp(task), "issue_number": task.get("issue_number"),
            "provider": meta.get("provider", ""), "model": meta.get("model", ""), "effort": meta.get("effort", ""),
            "ok": out is not None, "refused": refused, "error": error, "detail": detail,
            "text": out.text if out else "", "json": out.json if out else None,
            "usage": asdict(out.usage) if out else None, "honoured": out.honoured if out else None,
            "notes": out.notes if out else [], "argv": out.argv if out else [],
            "prompt_sha256": meta.get("prompt_sha256", ""), "prompt_bytes": meta.get("prompt_bytes", 0)}


def read_budget(path: Path | None) -> float | None:
    """left_usd from the budget file the job keeps across its role calls (None: no file given). A file
    that cannot be read counts as nothing left (never as the whole budget)."""
    if path is None:
        return None
    try:
        return max(float(json.loads(path.read_text(encoding="utf-8"))["left_usd"]), 0.0)
    except (OSError, ValueError, KeyError, TypeError):
        return 0.0


def write_budget(path: Path, left: float) -> None:
    path.write_text(json.dumps({"left_usd": round(max(left, 0.0), 4)}))


def cmd_role(a) -> int:
    from .cli import EXIT_ERROR, EXIT_NO, EXIT_OK, _settings
    settings = _settings()
    spec = settings.role(a.role)
    meta = {"provider": spec.provider, "model": spec.model, "effort": spec.effort}
    out_path = Path(a.out)
    task: dict = {}
    try:
        task = select_task(json.loads(Path(a.task).read_text(encoding="utf-8")), getattr(a, "fingerprint", ""))
        if a.workdir:
            task = {**task, "workdir": a.workdir}
        budget_file = Path(a.budget_file) if getattr(a, "budget_file", "") else None
        left = read_budget(budget_file)
        if left is not None:
            given = task.get("budget_left_usd")
            task = {**task, "budget_left_usd": left if not isinstance(given, (int, float)) else min(left, float(given))}
        out, meta = run_detailed(a.role, settings, task, disposable_workdir=bool(getattr(a, "throwaway_workdir", False)))
        if left is not None:
            write_budget(budget_file, left - float(out.usage.usd or 0))
    except Refused as exc:
        out_path.write_text(json.dumps(_record(a.role, task, meta, refused=exc.reason, detail=exc.detail), indent=1))
        print(f"role {a.role}: refused ({exc.reason}): {exc.detail}", file=sys.stderr)
        return EXIT_NO
    except (ProviderError, ValueError, OSError) as exc:
        out_path.write_text(json.dumps(_record(a.role, task, meta, error=type(exc).__name__,
                                               detail=sanitize.text(str(exc), 300)), indent=1))
        print(f"role {a.role}: could not run: {sanitize.text(str(exc), 300)}", file=sys.stderr)
        return EXIT_ERROR
    out_path.write_text(json.dumps(_record(a.role, task, meta, out), indent=1))
    for n in out.notes:
        print(f"role {a.role}: {n}")
    print(f"role {a.role}: done with {meta['provider']} (model {meta['model']}, effort {meta['effort']})")
    return EXIT_OK
