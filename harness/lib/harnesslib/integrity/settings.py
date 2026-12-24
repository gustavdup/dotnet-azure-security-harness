"""INT-SETTINGS (beta.5, PR D): the repo's harness settings are no weaker than the base's.

The settings set (v1), always read from the BASE tree, so a head that points its caller elsewhere does
not move it:
- every file under the settings folder: the `settings-dir` input of the base caller's gate and integrity
  jobs (`.harness` when the base has no such caller); in the harness repo also `harness/config/` and
  `.harness/`;
- CODEOWNERS in its three places (`.github/`, the top, `docs/`);
- `baseline.toml` wherever the base's `config_path_in_repo` points.

For each changed file in the set: when a weaken rule reads that file (weaken.rule_covers), every
weakening weaken.detect finds there is a hit; when no rule reads it, the hit is "needs a person".

Binding (by the pull request's class):
- agent: any hit is FAIL;
- person: a rule hit is WARN ("code-owner review applies"); "needs a person" is PASS with a notice;
- dependabot: any change to a settings file is FAIL ("Dependabot never changes settings").

The wider list (analyser files, NuGet.Config, .npmrc and others) is beta.6.
"""
from __future__ import annotations

import tomllib
from pathlib import Path

import yaml

from .. import agentpaths, weaken, wfregistry

CHECK = "INT-SETTINGS"
DEFAULT_DIR = ".harness"
HARNESS_DIRS = ("harness/config", ".harness")
CALLED = (".github/workflows/pr-gate.yml", ".github/workflows/addon-integrity.yml")
PASS, WARN, FAIL, ERROR = "PASS", "WARN", "FAIL", "ERROR"


class SettingsError(Exception):
    """The base caller cannot be read: the set is unknown, so the check fails closed."""


def _row(rid: str, status: str, detail: str = "", items=None) -> dict:
    return {"id": rid, "status": status, "detail": detail, "items": [str(i) for i in (items or [])]}


def _dir(value) -> str:
    p = agentpaths.norm(str(value).strip().strip("/")) if isinstance(value, str) and value.strip() else None
    if p is None:
        raise SettingsError(f"the base caller's settings-dir {str(value)[:80]!r} is not a plain repo folder")
    return p


def caller_dirs(base_tree: Path) -> list:
    """The settings-dir of every job in the base tree's workflows that calls the gate (pr-gate.yml) or the
    integrity workflow (`.harness` when a job leaves it out): the gate reads its settings from the gate
    call's folder, so both count (as integrity.workflow.settings_dirs_of). Empty when the base calls
    neither."""
    out = []
    wf = Path(base_tree) / ".github" / "workflows"
    for f in sorted(wf.glob("*.y*ml")) if wf.is_dir() else []:
        if f.suffix not in (".yml", ".yaml") or not f.is_file():
            continue
        try:
            doc = weaken.strict_load(f.read_text(encoding="utf-8", errors="replace"))
        except yaml.YAMLError:
            raise SettingsError(f"the base workflow {f.name} cannot be read") from None
        jobs = doc.get("jobs") if isinstance(doc, dict) else None
        if not isinstance(jobs, dict):
            continue
        # The pinned gate call (wfregistry.gate_call_ids, as guards and INT-WORKFLOW read it) and any other
        # job that calls the gate or the integrity workflow: the union, so the folder the gate reads is in.
        gate = set(wfregistry.gate_call_ids(doc))
        for jid, job in jobs.items():
            if jid in gate and isinstance(job, dict):
                w = job.get("with") if isinstance(job.get("with"), dict) else {}
                out.append(_dir(w["settings-dir"]) if w.get("settings-dir") else DEFAULT_DIR)
        for job in jobs.values():
            uses = job.get("uses") if isinstance(job, dict) else None
            if not isinstance(uses, str) or not uses.split("@", 1)[0].endswith(CALLED):
                continue
            w = job.get("with") if isinstance(job.get("with"), dict) else {}
            out.append(_dir(w["settings-dir"]) if "settings-dir" in w else DEFAULT_DIR)
    return sorted(set(out))


def settings_dirs(base_tree: Path, central: bool) -> list:
    dirs = caller_dirs(base_tree) or [DEFAULT_DIR]
    if central:
        dirs += list(HARNESS_DIRS)
    return sorted(set(dirs))


def baseline_paths(base_tree: Path, dirs: list) -> list:
    """`<dir>/baseline.toml` for each settings folder, and where the base's config_path_in_repo points."""
    out = {f"{d}/baseline.toml" for d in dirs}
    for d in dirs:
        f = Path(base_tree) / d / "baseline.toml"
        if not f.is_file():
            continue
        try:
            cfg = tomllib.loads(f.read_text(encoding="utf-8", errors="replace"))
        except tomllib.TOMLDecodeError:
            continue        # the base's own file: repo-baseline reports it; the folder rule still covers it
        p = cfg.get("config_path_in_repo")
        n = agentpaths.norm(str(p).strip().lstrip("/")) if isinstance(p, str) and p.strip() else None
        if n:
            out.add(n)
    return sorted(out)


def in_set(rel: str, dirs: list, baselines: list) -> bool:
    p = agentpaths.norm(rel)
    if p is None:
        return False
    return weaken.is_codeowners(rel) or p in baselines or any(p.startswith(d.rstrip("/") + "/") for d in dirs)


def evaluate(base_tree: Path, head_tree: Path, changed: list, cls: str, central: bool) -> list:
    """The INT-SETTINGS rows (plain dicts: id, status, detail, items) for one pull request."""
    try:
        dirs = settings_dirs(base_tree, central)
    except SettingsError as exc:
        return [_row(CHECK, ERROR, f"{exc}; the settings set is unknown")]
    baselines = baseline_paths(base_tree, dirs)
    files = sorted({str(c) for c in changed if in_set(str(c), dirs, baselines)})
    where = ", ".join(f"{d}/" for d in dirs)
    if not files:
        return [_row(CHECK, PASS, f"no settings file changed ({where}, CODEOWNERS, baseline.toml)")]
    rows = []
    for rel in files:
        rid = f"{CHECK}: {rel}"
        if cls == "dependabot":
            rows.append(_row(rid, FAIL, "Dependabot never changes settings: a person makes this change"))
            continue
        deleted = (Path(base_tree) / rel).is_file() and not (Path(head_tree) / rel).is_file()
        if weaken.rule_covers(rel) or deleted:
            hits = [str(w) for w in weaken.detect(Path(base_tree), Path(head_tree), [rel])]
            if deleted and not hits:
                # Review of #329, M7: the harness then reads its own default, which the base did not choose.
                hits = [f"deleted: {rel} (the harness default applies instead)"]
            if not hits:
                rows.append(_row(rid, PASS, "no weaker than the base"))
            elif cls == "agent":
                rows.append(_row(rid, FAIL, "an agent pull request makes a setting weaker", hits))
            else:
                rows.append(_row(rid, WARN, "weaker than the base: code-owner review applies", hits))
        elif cls == "agent":
            rows.append(_row(rid, FAIL, "needs a person: no rule can prove this settings change is not weaker"))
        else:
            rows.append(_row(rid, PASS, "notice: needs a person (no rule reads this file); code-owner review applies"))
    return rows


def run(ctx) -> list:
    """The check module entry (harnesslib.integrity contract): Rows for the light/full runner. The
    statuses already carry the binding above (person: WARN or a PASS notice; dependabot: FAIL)."""
    from .result import Row
    return [Row(r["id"], r["status"], r["detail"], r["items"])
            for r in evaluate(Path(ctx.base_tree), Path(ctx.head_tree), list(ctx.changed), ctx.cls, bool(ctx.central))]
