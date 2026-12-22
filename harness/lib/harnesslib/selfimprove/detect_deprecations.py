"""Detector deprecation: pinned actions archived or two majors behind, runner annotations
matching a fixed list of pattern ids, Deprecation and Sunset headers, a configured model id no
longer accepted. The text of an annotation is never stored or passed on.

Group D2 (4.0.0, plan 3.4). Four sources, each read only:

1. Pinned actions in the repo's workflows and composite actions (`uses: owner/repo@<sha> # vX.Y.Z`):
   GET /repos/{owner}/{repo} (archived) and GET /repos/{owner}/{repo}/releases/latest (two majors or
   more behind). Identity `deprecation:<owner/repo>@v<major>`.
2. Runner annotations of the triggering run (ctx.event workflow_run: its jobs' check-run annotations)
   or `annotations.json` under ctx.results_dir (a list of {path, message}). Each message is matched
   against PATTERNS; only the pattern id is kept. Identity `deprecation:annotation:<pattern id>`.
3. `Deprecation` and `Sunset` response headers: `api-deprecations.jsonl` under ctx.results_dir, one
   {method, path, deprecation, sunset} per line. Paths are reduced to a template (numbers become {n});
   the header values are kept only when they parse as a date. Identity `deprecation:api:<template>`.
4. A model id a provider no longer accepts: `model-check.json` under ctx.results_dir, a list of
   {role, provider, model, accepted}, checked against the roles the settings configure.
   Identity `deprecation:model:<provider>:<model>`.

Pins are issue only: an agent never edits a workflow. Category harness-fix in the harness repo (and
for annotations and API headers, which come from the harness's own workflows and client); a product
repo's own workflow pins are repo-config.
"""
from __future__ import annotations

import json
import re
from email.utils import parsedate_to_datetime
from pathlib import Path

MAJORS_BEHIND = 2

# Fixed pattern ids for runner annotations (the message is matched, never kept).
PATTERNS: dict[str, re.Pattern] = {
    "node-runtime-deprecated": re.compile(r"Node(?:\.js)?\s*\d+ actions are deprecated|"
                                          r"actions? (?:is|are) running on Node(?:\.js)?\s*\d+.*(?:deprecat|end of life|will be removed)", re.I),
    "set-output-deprecated": re.compile(r"`?set-output`? command is deprecated", re.I),
    "save-state-deprecated": re.compile(r"`?save-state`? command is deprecated", re.I),
    "command-disabled": re.compile(r"`?(?:add-path|set-env)`? command is disabled", re.I),
    "artifact-action-deprecated": re.compile(r"deprecated version of `?actions/(?:upload|download)-artifact", re.I),
    "runner-image-deprecated": re.compile(r"(?:ubuntu|windows|macos)-[\w.]+ (?:environment|image|runner) "
                                          r"(?:is deprecated|will be removed|is being deprecated)", re.I),
    "cache-service-deprecated": re.compile(r"(?:legacy|deprecated) (?:actions/)?cache service", re.I),
}

_ACTION = re.compile(r"^(?P<owner>[A-Za-z0-9](?:[A-Za-z0-9-]{0,38}))/(?P<repo>[A-Za-z0-9_.-]{1,100})(?:/[A-Za-z0-9_./-]*)?$")
_SHA = re.compile(r"^[0-9a-f]{40}$")
_PATH = re.compile(r"^[A-Za-z0-9_./-]{1,300}$")
_API_PATH = re.compile(r"^/[A-Za-z0-9_./{}-]{1,200}$")
_MODEL = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,99}$")
_IDENT_BAD = re.compile(r"[^a-z0-9_.@:/+-]+")
_NUM = re.compile(r"/[0-9]+(?=/|$)")


def _ident(value: str) -> str:
    return _IDENT_BAD.sub("-", str(value or "").lower()).strip("-")


def _major(v: str) -> int | None:
    from ..versions import vtuple
    t = vtuple(v)
    return int(t[0]) if t else None


# ------------------------------------------------------------------ 1. pinned actions


def pinned_actions(repo_root) -> dict:
    """owner/repo -> {"version": comment, "file": first file, "sha": pinned sha} for every action
    pinned to a full commit id with a version comment (the harness's own pin rule)."""
    from ..versions import _USES, _workflow_files
    out: dict = {}
    for f in _workflow_files(Path(repo_root)):
        try:
            text = f.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        for m in _USES.finditer(text):
            ref, sha, comment = m.group("ref"), m.group("sha"), m.group("comment") or ""
            am = _ACTION.match(ref)
            if not am or ref.startswith(".") or not _SHA.match(sha) or _major(comment) is None:
                continue
            name = f"{am.group('owner')}/{am.group('repo')}"
            out.setdefault(name, {"version": comment, "file": str(f.relative_to(repo_root)), "sha": sha})
    return out


def action_facts(gh, name: str) -> dict:
    """{"archived": bool | None, "latest": tag | ""} for one action repo (None / "" when unreadable)."""
    from .gh import GitHubError
    facts = {"archived": None, "latest": ""}
    try:
        facts["archived"] = bool(gh.request("GET", f"/repos/{name}").get("archived", False))
    except GitHubError:
        pass
    try:
        facts["latest"] = str(gh.request("GET", f"/repos/{name}/releases/latest").get("tag_name") or "")
    except GitHubError:
        pass
    return facts


def pin_findings(pins: dict, facts: dict) -> list:
    """[(name, why, pinned major, latest major)] with why in archived | majors_behind."""
    out = []
    for name, p in sorted(pins.items()):
        f = facts.get(name) or {}
        pinned = _major(p["version"])
        latest = _major(f.get("latest") or "")
        if f.get("archived"):
            out.append((name, "archived", pinned, latest))
        elif pinned is not None and latest is not None and latest - pinned >= MAJORS_BEHIND:
            out.append((name, "majors_behind", pinned, latest))
    return out


# ------------------------------------------------------------------ 2. annotations


def pattern_ids(message: str) -> list:
    """The fixed pattern ids a runner annotation matches (the message itself is dropped)."""
    text = str(message or "")[:2000]
    return [pid for pid, rx in PATTERNS.items() if rx.search(text)]


def annotations_from(ctx) -> list:
    """[{path, message}] from annotations.json in the results and the triggering run's jobs."""
    from .gh import GitHubError
    out: list = []
    if ctx.results_dir and Path(ctx.results_dir).is_dir():
        for p in sorted(Path(ctx.results_dir).rglob("annotations.json")):
            try:
                data = json.loads(p.read_text(encoding="utf-8"))
            except (OSError, UnicodeDecodeError, json.JSONDecodeError):
                continue
            out += [a for a in data if isinstance(a, dict)] if isinstance(data, list) else []
    wr = (ctx.event or {}).get("workflow_run") or {}
    run_id = wr.get("id") if isinstance(wr, dict) else None
    if ctx.gh is not None and isinstance(run_id, int):
        try:
            for job in ctx.gh.paginate(f"/repos/{ctx.repo}/actions/runs/{run_id}/jobs", {"per_page": 100}, key="jobs"):
                jid = job.get("id") if isinstance(job, dict) else None
                if isinstance(jid, int):
                    out += [a for a in ctx.gh.paginate(f"/repos/{ctx.repo}/check-runs/{jid}/annotations",
                                                       {"per_page": 100}) if isinstance(a, dict)]
        except GitHubError:
            pass
    return out


def annotation_findings(annotations: list) -> dict:
    """pattern id -> sorted safe file paths it was seen in."""
    found: dict = {}
    for a in annotations:
        for pid in pattern_ids(a.get("message")):
            paths = found.setdefault(pid, set())
            path = str(a.get("path") or "")
            if _PATH.match(path) and ".." not in path:
                paths.add(path)
    return {k: sorted(v) for k, v in sorted(found.items())}


# ------------------------------------------------------------------ 3. Deprecation and Sunset headers


def path_template(path: str) -> str:
    p = str(path or "").split("?", 1)[0]
    p = re.sub(r"^/repos/[^/]+/[^/]+", "/repos/{owner}/{repo}", p)
    return _NUM.sub("/{n}", p)


def _header_date(value) -> str:
    v = str(value or "").strip()
    if not v:
        return ""
    if v.startswith("@") and v[1:].isdigit():          # RFC 9745: @<epoch seconds>
        from datetime import datetime, timezone
        return datetime.fromtimestamp(int(v[1:]), timezone.utc).date().isoformat()
    try:
        return parsedate_to_datetime(v).date().isoformat()
    except (TypeError, ValueError, IndexError):
        return "yes" if v.lower() == "true" else ""


def header_findings(ctx) -> dict:
    """path template -> {"deprecation": date | "yes" | "", "sunset": date | ""}."""
    out: dict = {}
    if not ctx.results_dir or not Path(ctx.results_dir).is_dir():
        return out
    for p in sorted(Path(ctx.results_dir).rglob("api-deprecations.jsonl")):
        try:
            lines = p.read_text(encoding="utf-8").splitlines()
        except (OSError, UnicodeDecodeError):
            continue
        for line in lines:
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(rec, dict):
                continue
            tpl = path_template(rec.get("path"))
            dep, sun = _header_date(rec.get("deprecation")), _header_date(rec.get("sunset"))
            if not _API_PATH.match(tpl) or not (dep or sun):
                continue
            e = out.setdefault(tpl, {"deprecation": "", "sunset": ""})
            e["deprecation"] = e["deprecation"] or dep
            e["sunset"] = e["sunset"] or sun
    return out


# ------------------------------------------------------------------ 4. model ids


def model_findings(ctx) -> list:
    """[(provider, model, [roles])] for configured models a provider refused."""
    configured: dict = {}
    for role in ("create_issue", "review_issue", "plan", "code", "review"):
        try:
            spec = ctx.settings.role(role)
        except Exception:  # noqa: BLE001 - no settings for a role: nothing configured
            continue
        if spec.model and spec.model != "auto":
            configured.setdefault((spec.provider, spec.model), []).append(role)
    if not configured or not ctx.results_dir or not Path(ctx.results_dir).is_dir():
        return []
    refused: set = set()
    for p in sorted(Path(ctx.results_dir).rglob("model-check.json")):
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            continue
        for r in data if isinstance(data, list) else []:
            if isinstance(r, dict) and r.get("accepted") is False:
                refused.add((str(r.get("provider") or ""), str(r.get("model") or "")))
    return [(prov, model, roles) for (prov, model), roles in sorted(configured.items())
            if (prov, model) in refused and _MODEL.match(model)]


# ------------------------------------------------------------------ signals


def _target(ctx, harness_side: bool) -> tuple[str, str]:
    """(category, target_repo)."""
    from .model import Category
    if harness_side or ctx.is_harness_repo:
        return Category.HARNESS_FIX.value, ("" if ctx.is_harness_repo or not ctx.harness_repo else ctx.harness_repo)
    return Category.REPO_CONFIG.value, ""


def _has_input(ctx, name: str) -> bool:
    return bool(ctx.results_dir and Path(ctx.results_dir).is_dir() and next(Path(ctx.results_dir).rglob(name), None))


def detect(ctx) -> list:
    from .model import Evidence, Signal, SignalKind
    kind = SignalKind.DEPRECATION.value
    out: list = []
    if ctx.gh is not None and ctx.repo_root:
        pins = pinned_actions(ctx.repo_root)
        facts = {name: action_facts(ctx.gh, name) for name in pins}
        cat, target = _target(ctx, harness_side=False)
        for name, why, pinned, latest in pin_findings(pins, facts):
            p = pins[name]
            what = (f"The action {name} pinned at {p['version']} " +
                    ("is archived: it gets no more fixes." if why == "archived"
                     else f"is {latest - pinned} major versions behind the latest release ({facts[name]['latest']}).")
                    + " A person moves the pin (agents never edit workflows).")
            out.append(Signal(kind=kind, category=cat, repo=ctx.repo, identity=f"deprecation:{_ident(name)}@v{pinned}",
                              title=f"Pinned action {name} is " + ("archived" if why == "archived" else "two or more majors behind"),
                              summary=what, evidence=[Evidence(code=f"deprecation:{why}", file=p["file"],
                                                               message=f"{name} {p['version']}")],
                              affected=[p["file"]], target_repo=target, issue_only=True,
                              data={"source": "action-pin", "action": name, "why": why, "pinned": p["version"],
                                    "pinned_sha": p["sha"], "latest": facts[name]["latest"], "file": p["file"]}))
    for name, what in (("api-deprecations.jsonl", "API deprecation and sunset headers"),
                       ("model-check.json", "models a provider refused")):
        if not _has_input(ctx, name):
            # Nothing in this release writes these yet: say so instead of a clean "0 signals" (SI-6).
            ctx.notes.append(f"{what}: no {name} in the results")
    cat, target = _target(ctx, harness_side=True)
    for pid, paths in annotation_findings(annotations_from(ctx)).items():
        out.append(Signal(kind=kind, category=cat, repo=ctx.repo, identity=f"deprecation:annotation:{pid}",
                          title=f"Runner reports a deprecation ({pid})",
                          summary=(f"A workflow run reported a runner deprecation of the known kind {pid}. "
                                   "The annotation text is not kept; open the run to read it."),
                          evidence=[Evidence(code=pid, file=x) for x in paths[:20]] or [Evidence(code=pid)],
                          affected=paths[:50], target_repo=target, issue_only=False,
                          data={"source": "annotation", "pattern": pid, "files": paths[:50]}))
    for tpl, h in header_findings(ctx).items():
        out.append(Signal(kind=kind, category=cat, repo=ctx.repo, identity=f"deprecation:api:{_ident(tpl)}"[:200],
                          title=f"GitHub API call is deprecated: {tpl}"[:200],
                          summary=(f"A GitHub API call the harness makes ({tpl}) answered with a Deprecation"
                                   + (f" (sunset {h['sunset']})" if h["sunset"] else "") + " header."),
                          evidence=[Evidence(code="deprecation:api-header", message=f"deprecation {h['deprecation'] or '-'}, "
                                                                                    f"sunset {h['sunset'] or '-'}")],
                          affected=[tpl], target_repo=target, issue_only=False,
                          data={"source": "api-header", "path": tpl, **h}))
    for prov, model, roles in model_findings(ctx):
        mcat, mtarget = _target(ctx, harness_side=False)
        out.append(Signal(kind=kind, category=mcat, repo=ctx.repo, identity=f"deprecation:model:{_ident(prov)}:{_ident(model)}"[:200],
                          title=f"Model {model} is no longer accepted by {prov}"[:200],
                          summary=(f"The settings name model {model} for the roles {', '.join(roles)}, and {prov} no longer "
                                   "accepts it. A person picks another model (or auto) in the self-improvement settings."),
                          evidence=[Evidence(code="deprecation:model", message=f"{prov} {model}")],
                          affected=roles, target_repo=mtarget, issue_only=True,
                          data={"source": "model", "provider": prov, "model": model, "roles": roles}))
    return out
