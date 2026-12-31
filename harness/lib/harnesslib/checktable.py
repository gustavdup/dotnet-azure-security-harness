"""Check tables generated from harness/config/checks.yml (3.3 plain names).

The tables in harness/README.md, harness/docs/SETUP-GUIDE.md and harness/docs/CHECKS.md sit between
marker comments and are rewritten from checks.yml: the plain title and what the check protects
against first, the tool and the check id in a smaller column. A unit test (test_check_tables.py)
fails when a table and checks.yml disagree.

    python -m harnesslib.checktable            # rewrite the tables in place
    python -m harnesslib.checktable --check    # exit 1 when a table is out of date
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

import yaml

HARNESS = Path(__file__).resolve().parents[2]
ROOT = HARNESS.parent
CHECKS = HARNESS / "config" / "checks.yml"
PR_GATE = ROOT / ".github" / "workflows" / "pr-gate.yml"
GROUPS = ("Secrets", "Dependencies", "Code", "Tests", "Infrastructure", "Pipeline and exceptions")
WORKFLOW_WHEN = {"pr-gate": "Pull requests", "repo-nightly": "Nightly", "repo-watch": "Every 4 hours",
                 # 3.4.0: the estate jobs run once, in the harness repo.
                 "estate-github": "Nightly, harness repo", "estate-azure": "Nightly, harness repo (Azure)",
                 "estate-watch": "Every 4 hours, harness repo",
                 "self-improve": "Self-improvement runs"}   # 4.0.0
BEGIN = "<!-- generated:{name} from harness/config/checks.yml by `python -m harnesslib.checktable`; do not edit by hand -->"
END = "<!-- end generated:{name} -->"


def _cell(text: str) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ").strip()


def load(path: Path = CHECKS) -> list[dict]:
    """Every core check with its workflow: checks.yml order, then the core fragments (harness/config/checks.d/,
    4.0.0-beta.7). Beta checks are never listed: they never feed a verdict."""
    from . import policy
    from .weaken import strict_load         # SEC11-1: checks.yml is agent-writable (new-gate)
    data = strict_load(path.read_text(encoding="utf-8"))
    policy.load_registry(path)              # refuses a bad entry or fragment before any table is written
    out = []
    for wf, body in (data.get("workflows") or {}).items():
        for c in (body or {}).get("checks") or []:
            if c.get("planned") is True:   # 4.0.0: registered, not written yet; listed once it is wired
                continue
            out.append(dict(c, workflow=wf))
    out += [c for c in policy.fragment_entries(path.parent / policy.CORE_FRAGMENTS) if c.get("planned") is not True]
    return out


def _when(c: dict) -> str:
    when = WORKFLOW_WHEN.get(c["workflow"], c["workflow"])
    notes = []
    if c.get("requires") == "central":
        if "harness repo" not in when:
            notes.append("harness repo only")
    elif c.get("requires") == "code_security":
        notes.append("needs GitHub Code Security")
    elif c.get("requires") == "secret_protection":
        notes.append("needs GitHub Secret Protection")
    if c.get("optional"):
        notes.append("optional")
    return when + (f" ({', '.join(notes)})" if notes else "")


def _ordered(checks: list[dict]) -> list[dict]:
    return sorted(checks, key=lambda c: (GROUPS.index(c["group"]) if c.get("group") in GROUPS else len(GROUPS),
                                         bool(c.get("internal"))))


def summary_table(checks: list[dict]) -> str:
    """All checks, grouped: title and what it protects against first, tool and id small."""
    lines = ["| Check | Protects against | When | <sub>Tool and id</sub> |", "| --- | --- | --- | --- |"]
    group = None
    for c in _ordered(checks):
        if c.get("group") != group:
            group = c.get("group")
            lines.append(f"| **{_cell(group)}** | | | |")
        lines.append(f"| {_cell(c['title'])} | {_cell(c['protects'])} | {_cell(_when(c))} | "
                     f"<sub>{_cell(c['tool'])}, `{c['id']}`</sub> |")
    return "\n".join(lines)


def job_names(path: Path = PR_GATE) -> dict[str, str]:
    jobs = (yaml.safe_load(path.read_text(encoding="utf-8")) or {}).get("jobs") or {}
    return {jid: str(j.get("name") or jid) for jid, j in jobs.items() if isinstance(j, dict)}


def jobs_table(checks: list[dict], names: dict[str, str]) -> str:
    """pr-gate: which job runs which checks (the job that turns red names the check)."""
    by_job: dict[str, list[dict]] = {}
    for c in checks:
        if c["workflow"] == "pr-gate" and c.get("job"):
            by_job.setdefault(c["job"], []).append(c)
    lines = ["| Job | Checks | <sub>Ids</sub> |", "| --- | --- | --- |"]
    order = [j for j in names if j in by_job] + [j for j in by_job if j not in names]
    for jid in order:
        cs = by_job[jid]
        titles = ", ".join(_cell(c["title"]) for c in cs)
        ids = ", ".join(f"`{c['id']}`" for c in cs)
        lines.append(f"| {_cell(names.get(jid, jid))} | {titles} | <sub>{ids}</sub> |")
    return "\n".join(lines)


def reference(checks: list[dict]) -> str:
    """One section per check for harness/docs/CHECKS.md."""
    out = []
    for c in _ordered(checks):
        out += [f"### {_cell(c['title'])}", "",
                f"<sub>{_cell(c['tool'])}, `{c['id']}`, {_cell(c['group'])}</sub>", "",
                f"**Protects against:** {_cell(c['protects'])}.", "",
                f"- **When:** {_cell(_when(c))}",
                f"- **Detail:** {_cell(c.get('name', c['id']))}",
                f"- **Owner:** {_cell(c['owner'])}; response card [`{c.get('card', '')}`](USING.md#5-response-cards)"]
        if c.get("job"):
            out.append(f"- **Job:** {_cell(job_names().get(c['job'], c['job']))}")
        if c["workflow"] == "pr-gate" and c.get("mode") in ("light", "full"):   # only a declared mode is shown
            light = c["mode"] == "light"
            out.append("- **Gate mode:** " + ("light and full (one of the quick checks)" if light else "full gate only"))
        if c.get("turn_on"):
            out.append(f"- **Turn it on:** {_cell(c['turn_on'])}")
        if c.get("page_on_fail"):
            out.append("- **Pages** the on-call person when it fails")
        out.append("")
    return "\n".join(out).rstrip()


def blocks(checks: list[dict] | None = None) -> dict[str, str]:
    checks = load() if checks is None else checks
    return {"check-table": summary_table(checks), "job-table": jobs_table(checks, job_names()),
            "check-reference": reference(checks)}


# Which generated block lives in which file.
FILES = {
    HARNESS / "README.md": ("check-table", "job-table"),
    HARNESS / "docs" / "SETUP-GUIDE.md": ("check-table",),
    HARNESS / "docs" / "CHECKS.md": ("check-table", "check-reference"),
}


def render(text: str, name: str, body: str) -> str:
    begin, end = BEGIN.format(name=name), END.format(name=name)
    pattern = re.compile(re.escape(begin) + r"\n.*?\n" + re.escape(end), re.S)
    if not pattern.search(text):
        raise ValueError(f"no generated:{name} block")
    return pattern.sub(lambda _m: f"{begin}\n{body}\n{end}", text, count=1)


def update(write: bool) -> list[str]:
    """Rewrite (or only compare) every generated block; returns the files that were out of date."""
    stale = []
    b = blocks()
    for path, names in FILES.items():
        text = path.read_text(encoding="utf-8")
        new = text
        for name in names:
            new = render(new, name, b[name])
        if new != text:
            stale.append(str(path.relative_to(ROOT)))
            if write:
                path.write_text(new, encoding="utf-8")
    return stale


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="harnesslib.checktable")
    ap.add_argument("--check", action="store_true", help="only report tables that are out of date")
    a = ap.parse_args(argv)
    stale = update(write=not a.check)
    for s in stale:
        print(("out of date: " if a.check else "rewrote: ") + s)
    return 1 if (a.check and stale) else 0


if __name__ == "__main__":
    sys.exit(main())
