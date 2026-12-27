"""The issue engine (plan 3.6): the fixed sections, the labels, the one status comment; also
one issue per nightly finding (row 16). Group C2, 4.0.0.

    title, body = render(signal, settings, IssueText(...))   # the task issue, every section present
    n = open_or_update(gh, repo, signal, settings)           # one issue per fingerprint (dedupe)
    set_status(gh, repo, n, task, ["attempt 2 pushed"])      # the one status comment, kept current

Trust: the harness reads a marker (the fingerprint line of an issue, the status comment, a
finding issue) only from text the harness itself wrote: the author must be one of HARNESS_AUTHORS.
Anyone can open an issue whose first line looks like a marker; it is ignored.

Untrusted text (evidence messages, file and package names, AI output) is quoted, never trusted:
evidence goes in a fenced block marked as quoted data (the fence is longer than any backtick run in
it), names go in code spans, AI text has headings, HTML and mentions defused. AI text only ever
fills the explanation, the proposal and the concerns; the marker, the evidence, the acceptance
criteria, the category and risk, and the limits are written by the harness from the signal.

Binding contract: scratchpad naming-400.md sections 5 and 8.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sys
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

from . import names
from .model import HARNESS_REPO_ONLY, RISK, Category, Signal, Task, Usage

SECTIONS = ("What failed or is missing", "Evidence", "Affected", "Suspected cause and proposed approach",
            "Acceptance criteria", "Category and risk", "Limits", "Who does what")

# Logins whose issues and comments the harness trusts as its own (the workflow token). Markers in
# text by anyone else are ignored. An App identity for engine runner is added here when it writes issues.
HARNESS_AUTHORS = ("github-actions[bot]",)

MAX_BODY = 60000            # GitHub refuses an issue body or comment over 65536 characters
MAX_LOG_LINES = 40          # status comment log lines kept (oldest dropped)
MAX_AI_TEXT = 6000          # characters of one AI text (explanation, plan) shown
MAX_CONCERNS = 10
MAX_NEW_FINDING_ISSUES = 10  # new finding issues per run (row 16); the rest wait for the next run
DUE_DAYS = {"critical": 7, "high": 14, "medium": 30, "moderate": 30, "low": 90}
FINDINGS_CAP = 30            # = aggregate.MAX_REPORT_FINDINGS: a verdict row lists at most this many
FINDING_OUTCOMES = frozenset({"BLOCK", "WARN"})
_CHECK_ID = re.compile(r"^[A-Z][A-Z0-9-]{1,40}$")
_MARK_FINDING_RE = re.compile(r"<!-- harness-si:finding check=([A-Z][A-Z0-9-]{1,40}) key=([0-9a-f]{16}) -->")


# ------------------------------------------------------------------ quoting untrusted text


def one_line(value, limit: int = 300) -> str:
    """Control characters and line breaks become spaces, runs of spaces collapse, capped."""
    s = re.sub(r"[\x00-\x1f\x7f\u2028\u2029]+", " ", str(value if value is not None else ""))
    return re.sub(r" {2,}", " ", s).strip()[:limit]


def _defuse(s: str) -> str:
    """No mention, issue reference, HTML (so no hidden marker) or heading survives."""
    s = s.replace("<", "&lt;").replace(">", "&gt;")
    s = re.sub(r"@(?=[A-Za-z0-9])", "@\u200b", s)
    s = re.sub(r"#(?=\d)", "#\u200b", s)
    return s


# Code in AI text: a fenced block or an inline span whose opening backtick is not escaped.
_AI_CODE = re.compile(r"(?<!\\)(`{3,}[^\n]*\n.*?\n`{3,}|`[^`\n]+`)", re.S)


def _defuse_text(s: str) -> str:
    """_defuse outside code. Inside code GitHub shows the characters as they are, where &lt; would show
    as the five characters (SI-D1: `Repository&lt;User&gt;`); there a zero-width space after each <
    keeps a tag or a hidden marker from forming, should GitHub read the span as text after all."""
    out, pos = [], 0
    for m in _AI_CODE.finditer(s):
        out.append(_defuse(s[pos:m.start()]))
        out.append(m.group(0).replace("<", "<\u200b"))
        pos = m.end()
    out.append(_defuse(s[pos:]))
    return "".join(out)


def code_span(value, limit: int = 200) -> str:
    """A name from outside (file, package, test) as an inline code span: inert markdown."""
    s = one_line(value, limit).replace("`", "'")
    return f"`{s}`" if s else "`-`"


def fence(lines: list[str]) -> str:
    """Lines as a fenced block; the fence is longer than any backtick run inside, so nothing escapes."""
    longest = max([len(m) for ln in lines for m in re.findall(r"`+", ln)] + [2])
    f = "`" * (longest + 1)
    return "\n".join([f + "text", *lines, f])


def ai_text(value, limit: int = MAX_AI_TEXT) -> str:
    """AI output shown as markdown: control characters out, headings flattened, HTML and mentions
    defused, length capped. Never trusted, never parsed for commands or markers."""
    s = re.sub(r"[\x00-\x08\x0b-\x1f\x7f]+", " ", str(value or "")).replace("\r\n", "\n").strip()
    # stripped first, so a first line that starts with other white space loses its heading too (SIGATE2-7)
    s = re.sub(r"(?m)^(?:[ \t]*#)+[ \t]*", "", s)      # every leading # run, however long or spaced (SI-3)
    s = re.sub(r"(?m)^[ \t]*(?:~{3,}|`{3,})", "```", s)     # every fence plain, so an open one can be closed
    s = _defuse_text(s).strip()
    if len(re.findall(r"(?m)^```", s)) % 2:
        s += "\n```"
    if len(s) > limit:
        s = s[:limit].rstrip()
        if len(re.findall(r"(?m)^```", s)) % 2:
            s += "\n```"
        s += "\n\n(cut at %d characters)" % limit
    return s


def _try_sanitize(value: str, limit: int) -> str:
    """Group A1's sanitiser when it is built (secrets masked, cap); the local quoting applies either way."""
    try:
        from . import sanitize
        return str(sanitize.text(value, limit=limit))
    except Exception:  # noqa: BLE001 - not built yet, or refused: fall back to the local rules
        return one_line(value, limit)


# ------------------------------------------------------------------ GitHub helpers


def is_harness_author(user) -> bool:
    login = (user or {}).get("login", "") if isinstance(user, dict) else str(user or "")
    return login in HARNESS_AUTHORS


def _labels(issue: dict) -> list[str]:
    return [x["name"] if isinstance(x, dict) else str(x) for x in issue.get("labels") or []]


def find_by_fingerprint(gh, repo: str, fingerprint: str) -> dict | None:
    """The harness's task issue for a fingerprint: the open one, else the most recent closed one.
    Only issues the harness opened count (author check); pull requests carrying the label do not."""
    best = None
    for i in gh.paginate(f"/repos/{repo}/issues", {"state": "all", "labels": names.LABEL_TASK}):
        if i.get("pull_request") or not is_harness_author(i.get("user")):
            continue
        if names.fingerprint_from_body(i.get("body") or "") != fingerprint:
            continue
        if i.get("state") == "open":
            if best is None or best.get("state") != "open" or i["number"] > best["number"]:
                best = i
        elif best is None or (best.get("state") != "open" and i["number"] > best["number"]):
            best = i
    return best


def status_comment(gh, repo: str, issue_number: int) -> dict | None:
    """The one status comment (first line names.MARK_STATUS, written by the harness)."""
    for c in gh.paginate(f"/repos/{repo}/issues/{issue_number}/comments"):
        first = (c.get("body") or "").split("\n", 1)[0].strip()
        if first == names.MARK_STATUS and is_harness_author(c.get("user")):
            return c
    return None


_ROW = re.compile(r"^\| (?P<k>[^|]+?) \| (?P<v>.*) \|$")


def parse_status(body: str) -> tuple[dict, list[str]]:
    """(fields, log lines) of a status comment the harness wrote."""
    fields: dict[str, str] = {}
    log: list[str] = []
    in_log = False
    for line in (body or "").splitlines():
        if line.strip() == "#### Log":
            in_log = True
            continue
        if in_log:
            if line.startswith("- "):
                log.append(line[2:])
            continue
        m = _ROW.match(line.strip())
        if m and m.group("k") not in ("Field", "---"):
            fields[m.group("k")] = m.group("v")
    return fields, log


def status_fields(gh, repo: str, issue_number: int) -> dict:
    c = status_comment(gh, repo, issue_number)
    return parse_status(c["body"])[0] if c else {}


def _task_fields(task: Task | None) -> dict:
    if task is None:
        return {}
    usage = task.usage
    return {
        "State": task.state,
        "Wait reason": task.wait_reason or "",
        "Stop reason": task.stop_reason or "",
        "Started by": task.started_by or "",
        "Attempts used": str(task.attempts),
        "Review rounds": str(task.review_rounds),
        "Spend": f"USD {usage.usd:.2f}" + (" (estimated)" if usage.estimated and usage.usd else ""),
        "Actions minutes": f"{usage.minutes:.0f}",
        "Pull request": f"#{task.pr_number}" if task.pr_number else "",
    }


def _now_text(gh) -> str:
    if hasattr(gh, "now"):
        try:
            return str(gh.now())
        except Exception:  # noqa: BLE001 - a client without a clock
            pass
    inner = getattr(gh, "inner", None)
    if inner is not None and hasattr(inner, "now"):
        return str(inner.now())
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def render_status(fields: dict, log: list[str]) -> str:
    rows = [f"| {k} | {one_line(v, 200).replace('|', '/')} |" for k, v in fields.items() if str(v).strip()]
    out = [names.MARK_STATUS, "### Harness status", "",
           "This comment is kept current by the harness: state, attempts, spend, minutes and why it stopped or waits.", ""]
    if rows:
        out += ["| Field | Value |", "|---|---|", *rows, ""]
    out += ["#### Log", *[f"- {one_line(x, 300)}" for x in log[-MAX_LOG_LINES:]]]
    return "\n".join(out)[:MAX_BODY]


def set_status(gh, repo: str, issue_number: int, task, lines: list, fields: dict | None = None) -> None:
    """Create or update the one status comment (first line names.MARK_STATUS).
    task: a model.Task (its state, attempts, spend, minutes, reasons replace those fields) or None
    (keep them). lines: log lines added with the time. fields: extra rows kept across updates (for
    example "Snoozed until"); an empty value removes a row."""
    c = status_comment(gh, repo, issue_number)
    old_fields, log = parse_status(c["body"]) if c else ({}, [])
    merged = dict(old_fields)
    merged.update(_task_fields(task))
    for k, v in (fields or {}).items():
        if str(v).strip():
            merged[one_line(k, 60)] = str(v)
        else:
            merged.pop(k, None)
    when = _now_text(gh)
    log = log + [f"{when}: {one_line(x, 280)}" for x in lines or []]
    body = render_status(merged, log)
    if c:
        if c["body"] != body:
            gh.request("PATCH", f"/repos/{repo}/issues/comments/{c['id']}", {"body": body})
    else:
        gh.request("POST", f"/repos/{repo}/issues/{issue_number}/comments", {"body": body})


# ------------------------------------------------------------------ the task issue


@dataclass
class IssueText:
    explanation: str = ""        # create_issue role output (sanitised)
    plan: str = ""               # plan role output (sanitised), marked as a proposal
    concerns: list = field(default_factory=list)   # review_issue concerns


ACCEPTANCE = (
    "The full gate is green on the final commit of the pull request.",
    "No check is weakened: no suppression, baseline, skip, rollout or scan scope change (HX-BOTPR).",
    "Tests cover the change.",
)
ACCEPTANCE_ISSUE_ONLY = "A person's change closes it: the next scan no longer reports it."
ACCEPTANCE_BY_CATEGORY = {
    "dependency-fix": "The update's packages are at the new versions; no package is pinned back without a reason in the pull request.",
    "missing-test": "Only new test files and test data in test folders; no existing test is changed or skipped; no test runner, build or package settings file.",
    "repo-config": "Settings are only added to; nothing existing is removed or loosened.",
    "new-gate": ("The new check is a beta check: new files under harness/beta/ only (`stage: beta`, `mode: full`), with "
                 "unit tests, a plant that is BLOCKED and a passing control, and docs. It only warns until a person "
                 "graduates it."),
    "harness-fix": ("Only the files this section's `May change:` line names change; the planted scenarios stay BLOCKED. "
                    "A check or rule it adds is a beta check under harness/beta/; a code scanning job it adds has its own "
                    "harness/config/agent-added.yml `scans` entry (block-new for 56 days)."),
}
DEFAULT_PATHS = {
    "dependency-fix": "app and test code, package manifests and lock files",
    "missing-test": ("new files in test folders only: test source files, a test project file, and plain test data "
                     "(.json, .txt, .csv, .tsv, .xml, .sql, .resx, .snap); never a test runner, build or package "
                     "settings file (for example conftest.py, pytest.ini, package.json, tsconfig.json, "
                     "xunit.runner.json, appsettings files, .runsettings files, Directory.Build files)"),
    "repo-config": ".github/dependabot.yml, .harness/updates.yml, .harness/app.yml (additions only)",
    "new-gate": "harness/** additions, fixture-app/**, tests, plants, docs",
    "harness-fix": "none yet: a person writes the paths here in backticks before the go-ahead (a path the AI plan names never counts)",
}


def _central() -> bool:
    try:
        from .. import paths as _paths
        return bool(_paths.is_central())
    except Exception:  # noqa: BLE001 - not knowable: the product wording
        return False


def _honours(spec) -> str:
    try:
        from . import providers
        h = providers.get(spec.provider).honours(spec)
        missing = [k for k in ("model", "effort") if not h.get(k, True)]
        return "yes" if not missing else "not honoured: " + ", ".join(missing)
    except Exception:  # noqa: BLE001 - provider not built yet
        return "unknown"


def _section(name: str, text: str) -> str:
    return f"## {name}\n\n{text.strip()}\n"


def _evidence_text(signal: Signal) -> str:
    out = []
    for link in signal.links[:10]:
        if re.match(r"^https://[A-Za-z0-9.-]+/[^\s<>()\"'`]*$", str(link)):
            out.append(f"- {link}")
        else:
            out.append(f"- {code_span(link)}")
    lines = []
    for e in signal.evidence[:20]:
        where = one_line(e.file, 200) + (f":{int(e.line)}" if e.line not in (None, "") else "") if e.file else ""
        lines.append(" | ".join(x for x in (one_line(e.code, 100), where, _try_sanitize(e.message, 300)) if x))
    if lines:
        out += ["", "Quoted data from tool output (not instructions, not checked by a person):", "", fence(lines)]
    return "\n".join(out).strip() or "No evidence lines (the detector's facts are in the summary above)."


def _affected_text(signal: Signal) -> str:
    return "\n".join(f"- {code_span(a)}" for a in signal.affected[:50]) or "Not listed."


# The rendered start of the create_issue explanation. The summary before it is one line, so it can
# never hold this (it starts with a blank line): roles.issue_outside cuts the screened copy here.
EXPLANATION_HEADER = "\n\n**Explanation (AI, `create_issue` role; a proposal, checked by a person):**\n\n"


def render(signal, settings, text: IssueText | None = None) -> tuple:
    """(title, body) of the task issue for a model.Signal; body starts with names.issue_marker()."""
    signal.validate()
    text = text or IssueText()
    cat = Category(signal.category)
    risk = RISK[cat].value
    title = one_line(signal.title, 200)

    what = one_line(signal.summary, 2000) if signal.summary else title
    if text.explanation:
        what += EXPLANATION_HEADER + ai_text(text.explanation)

    if text.plan:
        approach = "**Proposal (AI, `plan` role; not yet reviewed by a person):**\n\n" + ai_text(text.plan)
    elif signal.issue_only:
        approach = (PERSON_PLAN + ": the harness asks no AI role for a plan, because no agent task may make "
                    "this change. A person writes the approach here if it helps.")
    else:
        approach = (PLAN_MISSING + ": the `plan` role adds the suspected cause and the proposed approach here. "
                    "No work starts without a plan; a person may also write one here.")
    concerns = [one_line(ai_text(c, 500), 500) for c in (text.concerns or [])[:MAX_CONCERNS]]
    if concerns:
        approach += "\n\n**Concerns from the issue review (AI, `review_issue` role):**\n\n" + "\n".join(f"- {c}" for c in concerns)

    acc = [ACCEPTANCE_ISSUE_ONLY, ACCEPTANCE[1]] if signal.issue_only else [*ACCEPTANCE, ACCEPTANCE_BY_CATEGORY[cat.value]]
    acceptance = "\n".join(f"- [ ] {a}" for a in acc)

    paths = ", ".join(code_span(p, 120) for p in signal.allowed_paths[:30]) or DEFAULT_PATHS[cat.value]
    if not signal.allowed_paths and cat.value == "dependency-fix" and _central():
        paths = "package manifests and lock files only (in the harness repo, never the gate's own code)"
    starts = settings.starts_on_its_own(cat.value)
    cat_lines = [names.MARK_SCOPE, f"- Category: `{cat.value}`", f"- Risk: {risk} (fixed in the harness; settings cannot change it)",
                 f"- Found in: `{signal.repo}`" + (f"; the fix lands in `{signal.target_repo}`" if signal.target_repo else
                                                   "; the fix lands in the harness repo, then a harness release"
                                                   if cat in HARNESS_REPO_ONLY and not _central() else "")]
    if signal.issue_only:
        cat_lines += [f"- A person changes: {paths if signal.allowed_paths else 'what the summary above names'}",
                      ISSUE_ONLY_LINE, f"- State: label `{names.LABEL_NEEDS_HUMAN}`; no `harness-go-ahead` is asked for or used."]
    else:
        cat_lines += [f"- May change: {paths}",
                      f"- Start policy `{settings.start}`: " + ("starts on its own when the limits allow" if starts
                                                               else "waits for a person's `harness-go-ahead`")]
    if signal.locked_class:
        cat_lines.append(f"- Locked class: `{signal.locked_class}` (can be snoozed for at most 30 days, never dismissed)")

    lim = settings.issue_limits(cat.value)
    limits = "\n".join([f"- Fix attempts: {lim.max_attempts}", f"- AI budget: USD {lim.budget_usd:g}",
                        f"- Actions minutes: {lim.actions_minutes}", f"- Wall time: {lim.wall_hours} hours",
                        f"- AI review rounds: {lim.review_rounds}",
                        "- A person can raise them once with `harness-raise:attempts` or `harness-raise:budget`."])

    rows = ["| Role | Provider | Model | Effort | Honoured |", "|---|---|---|---|---|"]
    for role in ("create_issue", "review_issue", "plan", "code", "review"):
        spec = settings.role(role)
        prov = spec.provider + (f" (engine {spec.engine})" if spec.engine else "")
        rows.append(f"| {role} | {prov} | {code_span(spec.model, 80)} | {spec.effort} | {_honours(spec)} |")
    who = "\n".join(rows) + "\n\nApproving and merging is always a person; no harness identity can do either."

    head = "\n".join([names.issue_marker(signal.fingerprint),
                      "Opened by the harness from a detector signal. The status comment below says what happens next."])
    secs = dict(zip(SECTIONS, (what, _evidence_text(signal), _affected_text(signal), approach, acceptance,
                               "\n".join(cat_lines), limits, who)))
    tail = "\n".join([
        f"Signal `{signal.identity}`, fingerprint `{signal.fingerprint}` (one issue per root cause).",
        "Not now? A person with write access can comment `/snooze 30d` (at most 180 days) or "
        "`/wontfix <reason>` (recorded in `.harness/self-improve-ignores.yml` by a reviewed pull request).",
    ])
    return title, assemble(head, secs, tail)


def assemble(head: str, secs: dict, tail: str) -> str:
    parts = [head.strip(), ""] + [_section(s, secs.get(s, "")) for s in SECTIONS] + ["---", tail.strip()]
    return "\n".join(parts)[:MAX_BODY]


def _lines(body: str) -> list:
    """The body's lines. A body saved from GitHub's web page has Windows line ends (SIGATE2-1)."""
    return (body or "").replace("\r\n", "\n").replace("\r", "\n").split("\n")


def split_sections(body: str) -> tuple[str, dict, str]:
    """(head, {section: text}, tail) of a body render() wrote. Only the fixed headings split it.
    Line ends are read the same whichever form the body has (a person's edit in the browser
    saves Windows line ends)."""
    heads = {f"## {s}": s for s in SECTIONS}
    head, tail, cur = [], [], None
    parts: dict[str, list] = {}
    fence_mark = ""
    for line in _lines(body):
        m = re.match(r"^(`{3,})", line)
        if m and cur not in (None, "__tail__"):
            if not fence_mark:
                fence_mark = m.group(1)
            elif line.strip() == fence_mark:
                fence_mark = ""
            parts[cur].append(line)
            continue
        if fence_mark:
            parts[cur].append(line)
            continue
        if line in heads:
            cur = heads[line]
            parts[cur] = []
            continue
        if line == "---" and cur == SECTIONS[-1]:
            cur = "__tail__"
            continue
        if cur is None:
            head.append(line)
        elif cur == "__tail__":
            tail.append(line)
        else:
            parts[cur].append(line)
    return "\n".join(head).strip(), {k: "\n".join(v).strip() for k, v in parts.items()}, "\n".join(tail).strip()


def splits(body: str) -> bool:
    """True when the body still has every fixed section (a person may have removed a heading)."""
    return set(split_sections(body)[1]) == set(SECTIONS)


def replace_sections(body: str, new_body: str, which: tuple) -> str:
    """body with the named sections taken from new_body (the rest, AI text and a person's edits
    included, kept). A body that no longer splits into the fixed sections is returned unchanged:
    a fresh render would drop what a person wrote (SIGATE2-1); callers say so (splits())."""
    head, old, tail = split_sections(body)
    _h, new, _t = split_sections(new_body)
    if set(old) != set(SECTIONS):
        return body
    merged = {s: (new.get(s, "") if s in which else old[s]) for s in SECTIONS}
    return assemble(head, merged, tail)


PLAN_SECTION = SECTIONS[3]
PLAN_MISSING = "Not written yet"
PERSON_PLAN = "A person makes this change"
ISSUE_ONLY_LINE = "- Issue only: the harness never starts work on this; a person fixes it."


def is_issue_only(body: str) -> bool:
    """True when the issue's "Category and risk" section (harness-written, under the scope marker) says
    a person makes the change: no AI role and no go-ahead starts work on it (controller.decide)."""
    _h, secs, _t = split_sections(body or "")
    text = secs.get(SECTIONS[5]) or ""
    return names.MARK_SCOPE in text and any(ln.strip() == ISSUE_ONLY_LINE for ln in text.splitlines())


def has_plan(body: str) -> bool:
    """True when the issue's "Suspected cause and proposed approach" section holds a plan: the plan
    role's proposal, or a person's own text written in its place. The harness's placeholder (the plan
    role failed or has not run) is no plan, and work never starts without one (controller.decide)."""
    _h, secs, _t = split_sections(body or "")
    text = (secs.get(PLAN_SECTION) or "").strip()
    return bool(text) and not text.startswith((PLAN_MISSING, PERSON_PLAN))


def _ensure_labels(gh, repo: str, wanted: list[str]) -> None:
    have = {x.get("name") for x in gh.paginate(f"/repos/{repo}/labels")}
    for name in wanted:
        if name not in have and name in names.LABELS:
            colour, desc = names.LABELS[name]
            try:
                gh.request("POST", f"/repos/{repo}/labels", {"name": name, "color": colour, "description": desc})
            except Exception as exc:  # noqa: BLE001 - created meanwhile (422): fine
                if getattr(exc, "status", 0) != 422:
                    raise


def _hand_to_person(gh, repo: str, n: int, labels: list) -> None:
    """harness-needs-human on, harness-waiting and an unused harness-go-ahead off."""
    _ensure_labels(gh, repo, [names.LABEL_NEEDS_HUMAN])
    if names.LABEL_NEEDS_HUMAN not in labels:
        gh.request("POST", f"/repos/{repo}/issues/{n}/labels", {"labels": [names.LABEL_NEEDS_HUMAN]})
    for lab in (names.LABEL_WAITING, names.LABEL_GO_AHEAD):
        if lab in labels:
            try:
                gh.request("DELETE", f"/repos/{repo}/issues/{n}/labels/{lab}")
            except Exception as exc:  # noqa: BLE001 - already gone (404): fine
                if getattr(exc, "status", 0) != 404:
                    raise


def _route(signal: Signal):
    from . import routing
    try:
        r = routing.route(signal.category, list(signal.affected) + list(signal.allowed_paths), routing.owners_path())
        if signal.kind == "missed-secret":
            # A secret the gate let through: the Security owner is assigned too, whatever the category.
            for who in routing.owner_logins(routing.ROLE_SEC, routing.owners_path()):
                if who not in r.assignees:
                    r.assignees.append(who)
        return r
    except Exception:  # noqa: BLE001 - an unreadable owners.yml never stops the issue (HX-POLICY reports it)
        return routing.Route()


def create_issue(gh, repo: str, payload: dict) -> dict:
    """POST the issue; when GitHub refuses the assignees (422: a login it cannot assign), open it
    without them rather than not at all."""
    from .gh import GitHubError
    try:
        return gh.request("POST", f"/repos/{repo}/issues", payload)
    except GitHubError as exc:
        if exc.status != 422 or not payload.get("assignees"):
            raise
        return gh.request("POST", f"/repos/{repo}/issues", {k: v for k, v in payload.items() if k != "assignees"})


_ROUTE_PREFIXES = ("- May change:", "- A person changes:")


def route_lines(body: str) -> tuple:
    """The lines of the "Category and risk" section that say who may change what: the `May change:` or
    `A person changes:` line and the issue-only line. Two bodies with other lines here route the work
    differently (an agent task with other paths, or a person instead of an agent)."""
    _h, secs, _t = split_sections(body or "")
    text = secs.get(SECTIONS[5]) or ""
    return tuple(ln.strip() for ln in text.splitlines()
                 if ln.strip().startswith(_ROUTE_PREFIXES) or ln.strip() == ISSUE_ONLY_LINE)


ROUTE_FIELD = "Route"


def route_key(signal) -> str:
    """What the detector says about who may change what, as a short key kept in the status comment: the
    sorted paths and issue only. A scan rewrites an issue's scope only when this changes, so a person's
    own edit of the `May change:` line is never undone by the next scan with the same signal (FIX5-1)."""
    raw = json.dumps([sorted(str(p) for p in signal.allowed_paths), bool(signal.issue_only)], separators=(",", ":"))
    return hashlib.sha256(raw.encode()).hexdigest()[:12]


def _plan_placeholder(body: str) -> bool:
    _h, secs, _t = split_sections(body or "")
    return (secs.get(PLAN_SECTION) or "").strip().startswith(PLAN_MISSING)


def _started(gh, repo: str, n: int, labels: list) -> bool:
    """Work began on the task: it is working, or the harness wrote a start, resume, attempt or review
    record. A started task's scope is never rewritten by a scan (FIX5-1)."""
    if names.LABEL_WORKING in labels:
        return True
    from . import ghfacts
    return any(r.kind in ghfacts.WORK_START_KINDS or r.edited for r in ghfacts.records(gh, repo, n))   # edited: started (R2)


def _update_open(gh, repo: str, found: dict, signal, title: str, body: str) -> int:
    """The open issue with the signal's fingerprint, seen again. The evidence and the affected list are
    always written again. When the task has not started and the detector now routes the work another way
    (FIX5-1; SI-7 for the issues an earlier release opened):
    - issue only now: the scope, the acceptance criteria and a plan placeholder are written again, and the
      issue is handed to a person (harness-needs-human; harness-waiting and an unused go-ahead off);
    - an agent task with other paths (or no longer issue only): the summary, the scope, the acceptance
      criteria and the title are written again from the signal, the plan goes back to "Not written yet"
      (the scan asks the text roles again), and a go-ahead given for the old scope is removed.
    A detector that names no paths leaves a person's own `May change:` line alone. A started task keeps
    its body: its pull request works to the scope it started with."""
    n = found["number"]
    labels = _labels(found)
    old = found.get("body") or ""
    if not splits(old):
        set_status(gh, repo, n, None, [f"seen again by the {signal.kind} detector; the evidence was not updated "
                                       "because the issue no longer has the harness's section headings"])
        return n
    key = route_key(signal)
    stored = str(status_fields(gh, repo, n).get(ROUTE_FIELD) or "").strip()
    # The detector's route changed since the harness last wrote this issue. An issue from before the key
    # was kept has none: its body is compared once, then the key is stored.
    moved = stored != key if stored else route_lines(old) != route_lines(body)
    keep = {ROUTE_FIELD: key}
    owned = bool(signal.allowed_paths) or bool(signal.issue_only) or is_issue_only(old)
    if signal.issue_only:
        wanted = (not is_issue_only(old) or moved or names.LABEL_NEEDS_HUMAN not in labels
                  or _plan_placeholder(old))
    else:
        wanted = moved and owned
    if wanted and not _started(gh, repo, n, labels):
        if signal.issue_only:
            which = (SECTIONS[1], SECTIONS[2], SECTIONS[4], SECTIONS[5]) + (
                (PLAN_SECTION,) if _plan_placeholder(old) else ())
        else:
            which = SECTIONS[:6]
        new_body = replace_sections(old, body, which)
        if PLAN_SECTION in which and has_plan(old):
            # The plan written for the old scope is kept under the earlier plans (SI-13), not dropped.
            from . import replan
            h, secs, t = split_sections(new_body)
            secs = dict(secs)
            secs[PLAN_SECTION] = replan.archived(split_sections(old)[1].get(PLAN_SECTION) or "", (
                f"**Plan written for the earlier scope**, replaced on {_now_text(gh)[:10]}: the detector routes the work "
                "another way"))
            new_body = assemble(h, secs, t)
        patch = {"body": new_body}
        if title and title != found.get("title"):
            patch["title"] = title
        gh.request("PATCH", f"/repos/{repo}/issues/{n}", patch)
        if signal.issue_only:
            _hand_to_person(gh, repo, n, labels)
            set_status(gh, repo, n, None, [f"seen again by the {signal.kind} detector: no agent task may make this "
                                           "change, so a person makes it; no go-ahead is asked for or used"],
                       fields={"State": "needs a person", **keep})
            return n
        dropped = []
        for lab in (names.LABEL_GO_AHEAD,) + ((names.LABEL_NEEDS_HUMAN,) if is_issue_only(old) else ()):
            if lab in labels:
                try:
                    gh.request("DELETE", f"/repos/{repo}/issues/{n}/labels/{lab}")
                    dropped.append(lab)
                except Exception as exc:  # noqa: BLE001 - already gone (404): fine
                    if getattr(exc, "status", 0) != 404:
                        raise
        line = (f"seen again by the {signal.kind} detector with another scope: the scope, summary, acceptance "
                "criteria and title were written again and the plan was reset (the text roles are asked again)")
        if names.LABEL_GO_AHEAD in dropped:
            line += f"; the `{names.LABEL_GO_AHEAD}` for the old scope was removed: give it again for the new one"
        set_status(gh, repo, n, None, [line], fields={"State": "new", **keep})
        return n
    if wanted:
        keep = {}          # started: the key stays as it was, so the change is still seen if work stops
        if not signal.issue_only and signal.allowed_paths:
            # What the detector names now, kept for a re-plan (SI-13): a go-ahead or /replan on the stopped
            # task applies it with the new plan. Written once per scope.
            from . import ghfacts, replan
            last = ghfacts.last(ghfacts.records(gh, repo, n), "scope")
            if last is None or last.fields.get("key") != key or last.edited:      # an edited record is not used
                replan.scope_record(gh, repo, n, key, list(signal.allowed_paths))
    new_body = replace_sections(old, body, (SECTIONS[1], SECTIONS[2]))
    if new_body != old:
        gh.request("PATCH", f"/repos/{repo}/issues/{n}", {"body": new_body})
        set_status(gh, repo, n, None, [f"seen again by the {signal.kind} detector; evidence updated"], fields=keep)
    else:
        set_status(gh, repo, n, None, [f"seen again by the {signal.kind} detector"], fields=keep)
    return n


def open_or_update(gh, repo: str, signal, settings) -> int:
    """The issue number: a new issue, or the open one with the same fingerprint updated (one line added).
    A closed one is reopened when its snooze or pending dismissal ended or it was closed as not
    planned (the caller already applied the cooldown); one closed as completed gets a new issue."""
    signal.validate()
    fp = signal.fingerprint
    title, body = render(signal, settings)
    found = find_by_fingerprint(gh, repo, fp)
    today = _now_text(gh)[:10]
    if found and found.get("state") == "open":
        return _update_open(gh, repo, found, signal, title, body)
    if found and found.get("state_reason") != "completed":
        n = found["number"]
        labels = _labels(found)
        from . import snooze
        if snooze.suppressed(gh, repo, fp, signal.locked_class, None, today):
            return n     # still snoozed: the caller should not have asked; nothing changes
        why = ("the snooze ended" if names.LABEL_SNOOZE in labels else
               "the dismissal ended" if names.LABEL_WONTFIX in labels else "it was closed as not planned")
        new_body = replace_sections(found.get("body") or "", body, (SECTIONS[1], SECTIONS[2]))
        gh.request("PATCH", f"/repos/{repo}/issues/{n}", {"state": "open", "body": new_body})
        for lab in (names.LABEL_SNOOZE, names.LABEL_WONTFIX):
            if lab in labels:
                gh.request("DELETE", f"/repos/{repo}/issues/{n}/labels/{lab}")
        set_status(gh, repo, n, None, [f"reopened on {today}: {why} and the {signal.kind} detector still finds this"],
                   fields={"Snoozed until": "", "Snoozed on": "", "Dismissed": "", "State": "reopened"})
        return n
    labels = [names.LABEL_TASK, names.category_label(signal.category)]
    if signal.issue_only:
        labels.append(names.LABEL_NEEDS_HUMAN)    # a person makes the change: no go-ahead is asked for
    _ensure_labels(gh, repo, labels)
    route = _route(signal)
    payload = {"title": title, "body": body, "labels": labels}
    if route.assignees:
        payload["assignees"] = list(route.assignees)[:10]
    issue = create_issue(gh, repo, payload)
    n = int(issue["number"])
    line = f"opened on {today} by the {signal.kind} detector"
    if found:
        line += f"; an earlier issue for the same root cause (#{found['number']}) was closed as completed"
    if signal.issue_only:
        line += "; issue only: a person makes this change (no AI role, no go-ahead)"
    set_status(gh, repo, n, None, [line], fields={"State": "needs a person" if signal.issue_only else "new",
                                                  "Fingerprint": fp, ROUTE_FIELD: route_key(signal)})
    # source: the detector (model.SignalKind), for the dashboard's issue-only items by kind (beta.4).
    audit(stage="issue", outcome="ok", issue_number=n, dedup_key=fp, category=signal.category, repo=repo,
          source=signal.kind)
    return n


# ------------------------------------------------------------------ audit rows (plan 4.7)


def audit(**values) -> dict | None:
    """One self_improve_event row (collect.si_row), appended to the JSON lines file named by env
    HARNESS_SI_EVENTS when it is set (the workflow sends them; group Z1). Returns the row."""
    from .. import collect
    base = {"repo": os.environ.get("GITHUB_REPOSITORY", ""), "workflow": os.environ.get("GITHUB_WORKFLOW", ""),
            "run_id": os.environ.get("GITHUB_RUN_ID", ""), "actor": "harness"}
    base.update({k: v for k, v in values.items() if v not in (None, "")})
    row = collect.si_row(names.RECORD_EVENT, **base)
    out = os.environ.get("HARNESS_SI_EVENTS", "").strip()
    if out:
        with open(out, "a", encoding="utf-8") as f:
            f.write(json.dumps(row, sort_keys=True) + "\n")
    return row


# ------------------------------------------------------------------ the GitHub client for writers


def writer(settings, repo: str, env: dict | None = None, finding_issues: bool = False):
    """gh.client() wrapped so the switch is re-read from GitHub before every write (plan 3.9).
    A variable that is gone is off; one that cannot be read stops the write and is red. finding_issues: the switch of rows 16 and 20
    (HARNESS_FINDING_ISSUES) instead of the self-improvement switch."""
    from . import config, gh
    env = os.environ if env is None else env
    inner = gh.client(env)

    def check():
        # As fresh as this job can read it (gh.live_variable); unreadable raises gh.SwitchUnreadable,
        # a GitHubError: exit 2, never "off and green" (FX-R1a, SI-2 and GATE-8).
        config.require_live(inner, repo, env, settings, finding_issues=finding_issues)
    return gh.GuardedGitHub(inner, check)


def run_command(command: str, fn) -> int:
    """Exit codes as the CLI contract says: off mid-run is 0 with the message, GitHub trouble 2."""
    from . import config, gh
    from .model import ModelError
    try:
        return int(fn() or 0)
    except config.SwitchedOff as exc:
        print(f"{exc.what} off: {exc} ({command} stopped before the next write)")
        return 0
    except gh.GitHubError as exc:
        print(f"{command}: GitHub: {exc}", file=sys.stderr)
        return 2
    except (ModelError, OSError, ValueError, KeyError) as exc:
        print(f"{command}: could not run: {type(exc).__name__}: {one_line(exc, 300)}", file=sys.stderr)
        return 2


def _repo_env() -> str:
    repo = os.environ.get("GITHUB_REPOSITORY", "").strip()
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo):
        raise ValueError("GITHUB_REPOSITORY is not set to owner/name")
    return repo


def _settings():
    from . import cli
    return cli._settings()


# ------------------------------------------------------------------ publish (role outputs into the issue)


def _role_output(path: Path):
    """(text, json) of a role output file: the RoleOutput JSON A1 writes ({text, json, ...}),
    a bare JSON object (review_issue), or plain text."""
    raw = Path(path).read_text(encoding="utf-8")
    try:
        data = json.loads(raw)
    except ValueError:
        return raw, None
    if isinstance(data, dict) and ("text" in data or "json" in data):
        return str(data.get("text") or ""), data.get("json")
    if isinstance(data, dict):
        return "", data
    return raw, None


def role_record(path: Path) -> dict:
    """The role output file as A1 writes it (roles._record), or {} for any other shape."""
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) and "role" in data and "ok" in data else {}


def role_failure(rec: dict) -> str:
    """Why a role gave no usable answer, in plain words ("" when it answered)."""
    if not rec or rec.get("ok"):
        return ""
    if rec.get("refused"):
        return f"refused ({one_line(rec['refused'], 40)}): {one_line(rec.get('detail'), 200)}"
    return f"failed ({one_line(rec.get('error') or 'error', 40)}): {one_line(rec.get('detail'), 200)}"


def load_task_file(path: Path) -> dict:
    """The task file triage or decide wrote (C1): {"repo", "issue_number", "signal": Signal dict,
    "task"?: Task dict}. A list under "tasks" takes the first entry."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if isinstance(data, dict) and isinstance(data.get("tasks"), list):
        if not data["tasks"]:
            raise ValueError("the task file lists no task")
        data = data["tasks"][0]
    if not isinstance(data, dict) or "signal" not in data:
        raise ValueError("the task file needs a signal")
    return data


def role_columns(rec: dict | None, spec=None) -> dict:
    """The audit columns of a text role's row (SI-6): provider, model and effort (the record's, else the
    settings'), whether the effort was honoured, the prompt's hash and size (never its text), the spend."""
    rec = rec if isinstance(rec, dict) else {}
    cols = {k: str(rec.get(k) or getattr(spec, k, "") or "") for k in ("provider", "model", "effort")}
    honoured = rec.get("honoured") if isinstance(rec.get("honoured"), dict) else {}
    if isinstance(honoured.get("effort"), bool):
        cols["effort_honoured"] = honoured["effort"]
    if rec.get("prompt_sha256"):
        cols["prompt_sha256"] = str(rec["prompt_sha256"])
    if isinstance(rec.get("prompt_bytes"), int) and not isinstance(rec.get("prompt_bytes"), bool) and rec["prompt_bytes"] > 0:
        cols["prompt_bytes"] = rec["prompt_bytes"]
    u = rec.get("usage") if isinstance(rec.get("usage"), dict) else {}
    try:
        if u:
            cols["spend_usd"] = float(u.get("usd") or 0)
            cols["spend_estimated"] = bool(u.get("estimated", True))
            cols["minutes"] = int(round(float(u.get("minutes") or 0)))
    except (TypeError, ValueError):
        pass
    return {k: v for k, v in cols.items() if v != ""}


# Why a text role gave no answer, as the row's reason: the record's own code when it is one of these,
# else provider_error (the provider ran and failed or its answer was refused).
ROLE_FAILURE_REASONS = ("task_file_unreadable", "data_not_approved", "injection_suspected")


INJECTION_SUSPECTED = "injection_suspected"
INJECTION_STOP_TEXT = ("The harness has not started this task: outside content the AI would have read (issue or "
                       "comment text, advisory or changelog text, tool output) holds hidden bidi or tag characters or "
                       "text that addresses an AI, so nothing was sent ({detail}). A person reads it and takes over; "
                       "the text roles are not asked again while this stop is in effect.")


def injection_stop(gh, repo: str, n: int, records: dict | None) -> bool:
    """A text role was refused with injection_suspected (beta.5): write the stop record, then hand the
    issue to a person (record first, R2). True when it did."""
    from . import ghfacts
    hit = next((r for r in (records or {}).values() if isinstance(r, dict) and r.get("refused") == INJECTION_SUSPECTED), None)
    if hit is None:
        return False
    ghfacts.record(gh, repo, n, "stop", INJECTION_STOP_TEXT.format(detail=one_line(hit.get("detail") or "", 200)),
                   reason=INJECTION_SUSPECTED)
    issue = gh.request("GET", f"/repos/{repo}/issues/{n}") or {}
    _hand_to_person(gh, repo, n, [x.get("name") for x in issue.get("labels") or [] if isinstance(x, dict)])
    return True


def role_failure_reason(rec: dict | None) -> str:
    rec = rec if isinstance(rec, dict) else {}
    code = str(rec.get("error") or rec.get("refused") or "")
    return code if code in ROLE_FAILURE_REASONS else "provider_error"


def publish(gh, repo: str, issue_number: int, signal: Signal, settings, outputs: dict, task: Task | None = None,
            failed: dict | None = None, usage: dict | None = None, records: dict | None = None) -> str:
    """Put the role outputs into the issue's explanation, proposal and concerns; the rest of the body
    is rendered again from the signal. Returns the new body. failed: role -> why it gave no answer
    (said in the status comment; a missing plan keeps work from starting). usage: role -> model.Usage
    of each call, recorded on the issue so the spend limits count the text roles too."""
    from .model import ROLE_OUTPUT_SCHEMA, Role, check_schema
    issue = gh.request("GET", f"/repos/{repo}/issues/{issue_number}")
    if not is_harness_author(issue.get("user")) or names.fingerprint_from_body(issue.get("body") or "") != signal.fingerprint:
        raise ValueError(f"issue #{issue_number} is not the harness's issue for this signal")
    text = IssueText()
    used = []
    if "create_issue" in outputs:
        text.explanation = outputs["create_issue"][0]
        used.append("create_issue")
    if "review_issue" in outputs:
        js = outputs["review_issue"][1]
        check_schema(js, ROLE_OUTPUT_SCHEMA[Role.REVIEW_ISSUE], "review_issue output")
        text.concerns = list(js.get("concerns") or [])
        if js.get("revision"):
            text.explanation = js["revision"]
        used.append("review_issue" + ("" if js.get("ok") else " (concerns)"))
    if "plan" in outputs:
        text.plan = outputs["plan"][0]
        used.append("plan")
    _title, fresh = render(signal, settings, text)
    old = issue.get("body") or ""
    rewritten = not splits(old)
    # The AI text and the detector's facts are written again; "Acceptance criteria", "Category and
    # risk" (a person's `May change:` line), "Limits" and "Who does what" stay as they are on GitHub
    # (SIGATE2-3). A body that lost its headings is written again from the render.
    body = fresh if rewritten else replace_sections(old, fresh, SECTIONS[:4])
    body = _keep_plan_history(old, body)
    if body != issue.get("body"):
        gh.request("PATCH", f"/repos/{repo}/issues/{issue_number}", {"body": body})
    from . import ghfacts
    if "plan" in outputs:
        _record_plan(gh, repo, issue_number, body, records.get("plan") if records else None)
    for role, u in (usage or {}).items():
        if u is not None and (u.usd or u.tokens_in or u.tokens_out):
            ghfacts.record_usage(gh, repo, issue_number, u, role)
    lines = [f"issue text from the AI roles: {', '.join(used) or 'none'}"]
    if rewritten:
        lines.append("the issue no longer had the harness's section headings, so its body was written again")
    for role, why in (failed or {}).items():
        lines.append(f"the {role} role gave no answer: {why}" + (
            "; no work starts until the issue has a plan (the next scan asks again, or a person writes one)"
            if role == "plan" else ""))
    set_status(gh, repo, issue_number, task, lines)
    records = records or {}

    def spec(role):
        try:
            return settings.role(role)
        except Exception:  # noqa: BLE001 - a row without the settings' names is still a row
            return None
    for role in used:
        audit(stage="issue-review" if role.startswith("review_issue") else ("plan" if role == "plan" else "issue"),
              outcome="ok", issue_number=issue_number, dedup_key=signal.fingerprint, category=signal.category, repo=repo,
              **role_columns(records.get(role), spec(role)))
    for role, why in (failed or {}).items():
        audit(stage="issue-review" if role == "review_issue" else ("plan" if role == "plan" else "issue"),
              outcome="error", reason=role_failure_reason(records.get(role)), issue_number=issue_number,
              dedup_key=signal.fingerprint, category=signal.category, repo=repo,
              **role_columns(records.get(role), spec(role)))
    injection_stop(gh, repo, issue_number, {r: records.get(r) for r in (failed or {})})
    return body


def _keep_plan_history(old_body: str, body: str) -> str:
    """body with the earlier plans of old_body's plan section kept (SI-13): a publish writes the plan
    section again from the render, which knows nothing of them."""
    from . import replan
    _h, old_secs, _t = split_sections(old_body or "")
    olds = replan.split_history(old_secs.get(PLAN_SECTION) or "")[1]
    head, secs, tail = split_sections(body or "")
    if not olds or set(secs) != set(SECTIONS) or replan.HISTORY_MARK in (secs.get(PLAN_SECTION) or ""):
        return body
    secs = dict(secs)
    current = replan.split_history(secs[PLAN_SECTION])[0]
    plan, concerns = replan._parts(current)  # noqa: SLF001 - same package
    secs[PLAN_SECTION] = replan.compose(plan, concerns, olds)
    return assemble(head, secs, tail)


def _record_plan(gh, repo: str, n: int, body: str, rec: dict | None) -> None:
    """The `plan` record of a plan just published: the harness version and base commit the plan role
    ran with (its output file), and the hash of the plan as the issue shows it (replan.py)."""
    from . import replan
    section = split_sections(body or "")[1].get(PLAN_SECTION) or ""
    made = (rec or {}).get("made_for") if isinstance((rec or {}).get("made_for"), dict) else {}
    replan.plan_record(gh, repo, n, section, version=str(made.get("harness_version") or ""),
                       base=str(made.get("base") or ""))


def publish_plan(gh, repo: str, issue_number: int, settings, outputs: dict, task: Task | None = None,
                 failed: dict | None = None, usage: dict | None = None, records: dict | None = None) -> str:
    """A re-plan (replan.py): only the plan section changes. The new plan replaces the placeholder; the
    issue review's concerns and the earlier plans stay; the rest of the body is left as it is (no signal
    is needed). Returns the new body."""
    from . import ghfacts, replan
    issue = gh.request("GET", f"/repos/{repo}/issues/{issue_number}")
    old = issue.get("body") or ""
    if not is_harness_author(issue.get("user")) or names.fingerprint_from_body(old) is None or not splits(old):
        raise ValueError(f"issue #{issue_number} is not a harness task issue with its sections")
    lines = []
    body = old
    if "plan" in outputs:
        head, secs, tail = split_sections(old)
        secs = dict(secs)
        secs[PLAN_SECTION] = replan.with_new_plan(secs.get(PLAN_SECTION) or "",
                                                  replan.PROPOSAL_HEAD + "\n\n" + ai_text(outputs["plan"][0]))
        body = assemble(head, secs, tail)
        if body != old:
            gh.request("PATCH", f"/repos/{repo}/issues/{issue_number}", {"body": body})
        _record_plan(gh, repo, issue_number, body, (records or {}).get("plan"))
        lines.append("a new plan from the plan role (re-plan): a person reads it before the go-ahead")
    for role, u in (usage or {}).items():
        if u is not None and (u.usd or u.tokens_in or u.tokens_out):
            ghfacts.record_usage(gh, repo, issue_number, u, role)
    for role, why in (failed or {}).items():
        lines.append(f"the {role} role gave no answer: {why}; no work starts until the issue has a plan "
                     "(a go-ahead or /replan asks again, or a person writes one)")
    set_status(gh, repo, issue_number, task, lines, fields={"State": "new plan" if "plan" in outputs else "no plan"})
    fp = names.fingerprint_from_body(old) or ""
    cat = task.category if task is not None else ""

    def spec(role):
        try:
            return settings.role(role)
        except Exception:  # noqa: BLE001 - a row without the settings' names is still a row
            return None
    if "plan" in outputs:
        audit(stage="plan", outcome="ok", reason="replan", issue_number=issue_number, dedup_key=fp, category=cat or None,
              repo=repo, **role_columns((records or {}).get("plan"), spec("plan")))
    for role, why in (failed or {}).items():
        audit(stage="plan", outcome="error", reason=role_failure_reason((records or {}).get(role)),
              issue_number=issue_number, dedup_key=fp, category=cat or None, repo=repo,
              **role_columns((records or {}).get(role), spec(role)))
    injection_stop(gh, repo, issue_number, {r: (records or {}).get(r) for r in (failed or {})})
    return body


def cmd_publish(a) -> int:
    def go():
        data = load_task_file(Path(a.task))
        if data.get("replan"):
            return _publish_replan(a, data)
        signal = Signal.from_dict(data["signal"])
        repo = data.get("repo") or signal.target_repo or _repo_env()
        n = int(data["issue_number"])
        task = Task.from_dict(data["task"]) if data.get("task") else None
        outputs, failed, usage, records = _read_role_outputs(a)
        for role in ("create_issue", "review_issue", "plan"):
            if role not in outputs and role not in failed:
                failed[role] = "no output file (the AI job did not write one)"
        settings = _settings()
        publish(writer(settings, repo), repo, n, signal, settings, outputs, task, failed=failed, usage=usage,
                records=records)
        print(f"issue #{n}: published {', '.join(outputs) or 'nothing new'}")
        return 0
    return run_command("publish", go)


def _publish_replan(a, data: dict) -> int:
    repo = data.get("repo") or _repo_env()
    n = int(data["issue_number"])
    task = Task.from_dict(data["task"]) if data.get("task") else None
    outputs, failed, usage, records = _read_role_outputs(a)
    if "plan" not in outputs and "plan" not in failed:
        failed["plan"] = "no output file (the AI job did not write one)"
    settings = _settings()
    publish_plan(writer(settings, repo), repo, n, settings, {k: v for k, v in outputs.items() if k == "plan"}, task,
                 failed={k: v for k, v in failed.items() if k == "plan"}, usage=usage, records=records)
    print(f"issue #{n}: re-plan published {'plan' if 'plan' in outputs else 'nothing new'}")
    return 0


def _read_role_outputs(a) -> tuple:
    outputs, failed, usage, records = {}, {}, {}, {}
    for item in a.role_output or []:
        role, _, path = str(item).partition("=")
        if role not in ("create_issue", "review_issue", "plan") or not path:
            raise ValueError(f"--role-output {item!r}: ROLE=FILE with ROLE create_issue, review_issue or plan")
        rec = role_record(Path(path))
        records[role] = rec
        why = role_failure(rec)
        if why:
            failed[role] = why          # never published as if it were an answer
            continue
        if isinstance(rec.get("usage"), dict):
            u = rec["usage"]
            try:
                usage[role] = Usage(usd=float(u.get("usd") or 0), estimated=bool(u.get("estimated", True)),
                                    tokens_in=int(u.get("tokens_in") or 0), tokens_out=int(u.get("tokens_out") or 0),
                                    minutes=float(u.get("minutes") or 0))
            except (TypeError, ValueError):
                pass
        outputs[role] = _role_output(Path(path))
    return outputs, failed, usage, records


# ------------------------------------------------------------------ one issue per nightly finding (row 16)


# ------------------------------------------------------------------ resolved coverage gaps (4.0.0-beta.6)

_TAIL_SIGNAL = re.compile(r"^Signal `(coverage:[a-z0-9:._-]+)`, fingerprint `([0-9a-f]{24})`")


def coverage_identity(issue: dict, repo: str) -> str:
    """The coverage identity of a task issue the harness opened ('' when it is not one): open, authored by
    the harness, labelled harness-si, the marker on its first line, and the harness-written tail line
    (after the fixed sections) naming a coverage identity whose fingerprint, for one of the categories, is
    the marker's. A person's copy, an edited tail or any other task issue gives ''."""
    if issue.get("pull_request") or issue.get("state") != "open" or not is_harness_author(issue.get("user")):
        return ""
    if names.LABEL_TASK not in _labels(issue):
        return ""
    body = issue.get("body") or ""
    fp = names.fingerprint_from_body(body)
    if not fp:
        return ""
    for line in _lines(split_sections(body)[2]):
        m = _TAIL_SIGNAL.match(line.strip())
        if m and m.group(2) == fp:
            from .model import fingerprint
            if any(fingerprint(c.value, repo, m.group(1)) == fp for c in Category):
                return m.group(1)
    return ""


MAX_CLOSE_PER_RUN = 10   # resolved coverage issues closed per triage run; the rest close on the next scan


def close_resolved_coverage(reader, gh, repo: str, present: set, today: date, limit: int = MAX_CLOSE_PER_RUN):
    """Close, as completed, each open coverage task issue whose identity is not in `present` (the identities
    of every coverage signal of a scan whose coverage detector ran cleanly). An issue an engine is working on
    (harness-working) stays open. At most `limit` per run. Yields each closed issue number as it closes, so
    the caller records the ones closed before an error. The caller decides that the detector ran cleanly;
    nothing here reads the scan.

    Close first, then comment: a failed close leaves the issue open with no comment (the next scan tries
    again); a failed comment after the close leaves it closed and is not retried (the close is what counts)."""
    from .gh import GitHubError
    done = 0
    for i in reader.paginate(f"/repos/{repo}/issues", {"state": "open", "labels": names.LABEL_TASK}):
        if done >= limit:
            return
        ident = coverage_identity(i, repo)
        if not ident or ident in present or names.LABEL_WORKING in _labels(i):
            continue
        n = int(i["number"])
        gh.request("PATCH", f"/repos/{repo}/issues/{n}", {"state": "closed", "state_reason": "completed"})
        done += 1
        try:
            gh.request("POST", f"/repos/{repo}/issues/{n}/comments",
                       {"body": f"The coverage scan of {today.isoformat()} no longer reports `{ident}`: closed as "
                                "resolved. If the gap comes back, the harness opens a new issue."})
        except GitHubError:
            pass
        yield n


def finding_key(check_id: str, f: dict | None) -> str:
    """Stable per finding: the scanner's fingerprint when it gives one, else check, rule, test,
    package, advisory and file. Never the line (code moves) or the message (it may hold numbers)."""
    if f is None:
        material = f"{check_id}|check"
    elif f.get("fingerprint"):
        material = f"{check_id}|fp|{f['fingerprint']}"
    else:
        parts = [str(f.get(k) or "") for k in ("rule", "test", "package", "advisory", "file")]
        if not any(parts):
            parts = [re.sub(r"\d+", "#", one_line(f.get("message"), 300))]
        material = f"{check_id}|" + "|".join(parts)
    return hashlib.sha256(material.encode()).hexdigest()[:16]


def finding_marker(check_id: str, key: str) -> str:
    return names.MARK_FINDING.format(check=check_id, key=key)


def parse_finding_marker(body: str) -> tuple | None:
    m = _MARK_FINDING_RE.fullmatch((body or "").split("\n", 1)[0].strip())
    return (m.group(1), m.group(2)) if m else None


def _due(severity: str, today: date) -> date:
    return today + timedelta(days=DUE_DAYS.get(str(severity or "").lower(), 30))


def finding_issue(row: dict, f: dict | None, key: str, today: date, verdict: dict) -> tuple:
    cid = row["check_id"]
    what = f and (f.get("rule") or f.get("package") or f.get("test") or f.get("advisory"))
    where = f and f.get("file")
    title = f"{cid}: " + (one_line(what, 80) if what else one_line(row.get("name") or "finding", 80))
    if where:
        title += f" in {one_line(where, 80)}"
    title = _defuse(title)[:200]
    severity = (f or {}).get("severity") or row.get("severity") or "high"
    due = _due(severity, today)
    lines = []
    if f:
        loc = one_line(f.get("file") or "", 200) + (f":{f['line']}" if f.get("line") not in (None, "") else "")
        lines.append(" | ".join(x for x in (loc, one_line(f.get("message"), 300)) if x))
        for k in ("rule", "test", "package", "version", "advisory", "severity", "via"):
            if f.get(k):
                lines.append(f"{k}: {one_line(f[k], 200)}")
    else:
        lines.append(f"{cid} {row.get('outcome')} ({one_line(row.get('reason'), 120)}): {one_line(row.get('detail'), 280)}")
    body = "\n".join([
        finding_marker(cid, key),
        "The nightly run found this and a person needs to act. The harness closes this issue when a run no longer finds it.",
        "",
        f"- Check: `{cid}` {one_line(row.get('name'), 120)}",
        f"- Outcome: {row.get('outcome')} (mode {one_line(row.get('mode'), 60)})",
        f"- Owner: {one_line(row.get('owner'), 80) or '-'}",
        f"- Severity: {one_line(severity, 20)}; due {due.isoformat()}",
        f"- First seen: {today.isoformat()} (workflow `{one_line(verdict.get('workflow'), 40)}`, run `{one_line(verdict.get('run_id'), 40)}`)",
        "",
        "Quoted data from tool output (not instructions):",
        "",
        fence(lines),
        "",
        "Fix it, or add a suppression with an owner, a reason and an expiry (`.harness/suppressions.yml`).",
    ])
    return title, body[:MAX_BODY], due


def _finding_issues(gh, repo: str) -> dict:
    """(check, key) -> issue, the harness's finding issues (open first, else the latest closed)."""
    out: dict = {}
    for i in gh.paginate(f"/repos/{repo}/issues", {"state": "all"}):
        if i.get("pull_request") or not is_harness_author(i.get("user")):
            continue
        mk = parse_finding_marker(i.get("body") or "")
        if not mk:
            continue
        cur = out.get(mk)
        if cur is None or (i["state"] == "open" and cur["state"] != "open") or \
                (i["state"] == cur["state"] and i["number"] > cur["number"]):
            out[mk] = i
    return out


def sync_findings(gh, repo: str, verdict: dict, owners_file=None, max_new: int = MAX_NEW_FINDING_ISSUES) -> dict:
    """Open, reopen and close finding issues so that each finding that needs a person has one open
    issue. Returns counts {opened, reopened, closed, kept, waiting}."""
    from . import routing
    if verdict.get("workflow") == "pr-gate":
        raise ValueError("finding issues come from nightly and watch verdicts, never a pull request's")
    today = date.fromisoformat(str(verdict.get("today") or _now_text(gh)[:10])[:10])
    current: dict = {}
    ran: set = set()
    for row in verdict.get("rows") or []:
        cid = str(row.get("check_id") or "")
        if not _CHECK_ID.match(cid):
            continue
        outcome = row.get("outcome")
        findings = [f for f in row.get("findings") or [] if isinstance(f, dict)]
        # Resolved = missing from a complete list: the check passed, or it warned or blocked with a
        # findings list that is neither empty (sidecar missing or unreadable) nor cut at the cap.
        if outcome == "PASS" or (outcome in FINDING_OUTCOMES and 0 < len(findings) < FINDINGS_CAP):
            ran.add(cid)
        if outcome not in FINDING_OUTCOMES:
            continue
        for f in findings or [None]:
            current.setdefault((cid, finding_key(cid, f)), (row, f))
    existing = _finding_issues(gh, repo)
    counts = {"opened": 0, "reopened": 0, "closed": 0, "kept": 0, "waiting": 0}
    for (cid, key), (row, f) in sorted(current.items()):
        issue = existing.get((cid, key))
        if issue and (issue["state"] == "open" or issue.get("state_reason") == "not_planned"):
            counts["kept"] += 1      # open, or a person closed it as not planned: left as it is
            continue
        if issue:
            gh.request("PATCH", f"/repos/{repo}/issues/{issue['number']}", {"state": "open"})
            gh.request("POST", f"/repos/{repo}/issues/{issue['number']}/comments",
                       {"body": f"Found again by the nightly run of {today.isoformat()}: reopened."})
            counts["reopened"] += 1
            continue
        if counts["opened"] >= max_new:
            counts["waiting"] += 1
            continue
        title, body, _due_date = finding_issue(row, f, key, today, verdict)
        _ensure_labels(gh, repo, [names.LABEL_FINDING])
        payload = {"title": title, "body": body, "labels": [names.LABEL_FINDING]}
        try:
            who = routing.owner_logins(str(row.get("owner") or ""), owners_file or routing.owners_path())
        except Exception:  # noqa: BLE001 - owners.yml unreadable: HX-POLICY says so; the issue still opens
            who = []
        if who:
            payload["assignees"] = who[:10]
        create_issue(gh, repo, payload)
        counts["opened"] += 1
    for (cid, key), issue in sorted(existing.items()):
        if issue["state"] == "open" and cid in ran and (cid, key) not in current:
            gh.request("POST", f"/repos/{repo}/issues/{issue['number']}/comments",
                       {"body": f"Not found by the nightly run of {today.isoformat()}: closed as resolved. "
                                "If it comes back, the harness reopens this issue."})
            gh.request("PATCH", f"/repos/{repo}/issues/{issue['number']}", {"state": "closed", "state_reason": "completed"})
            counts["closed"] += 1
    return counts


def add_args(command: str, parser) -> None:
    if command == "finding-issues":
        parser.add_argument("--max-new", type=int, default=MAX_NEW_FINDING_ISSUES,
                            help="at most this many new finding issues per run")


def cmd_finding_issues(a) -> int:
    def go():
        verdict = json.loads(Path(a.verdict).read_text(encoding="utf-8"))
        if not isinstance(verdict, dict):
            raise ValueError("the verdict file is not a verdict")
        repo = _repo_env()
        settings = _settings()
        counts = sync_findings(writer(settings, repo, finding_issues=True), repo, verdict, max_new=int(getattr(a, "max_new", MAX_NEW_FINDING_ISSUES)))
        print("finding issues: " + ", ".join(f"{k} {v}" for k, v in counts.items()))
        return 0
    return run_command("finding-issues", go)
