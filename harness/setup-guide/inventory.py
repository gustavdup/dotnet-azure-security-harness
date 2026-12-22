#!/usr/bin/env python3
"""Inventory of everything a person can run, set, read or be paged by in the harness, read from the code.

The Setup and usage guide (harness/setup-guide/index.html, built from harness/docs/USING.md,
harness/docs/SETUP-GUIDE.md, harness/docs/CHECKS.md and harness/azure/setup-questions.json) must have
an entry for every item listed here. harness/tests/test_guide_coverage.py fails when one is missing,
so a new workflow, setting, step, check, script or rule cannot land without a guide entry.

Fail-closed: every source is scanned as a whole (every workflow file, every file in harness/bin/,
every config file, every Bicep resource type, ...). A thing that people never touch is left out only
through EXCLUDE below, each with the reason.

Granularity (on purpose, so the list stays readable):
- workflows: the file, each trigger and each input of workflow_call or
  workflow_dispatch (in that workflow's section of the guide), each cron schedule, each `vars.*`, `secrets.*` and
  `environment:` name (anywhere in the guide);
- config files (harness/config/, harness/templates/settings/, .harness/, the baseline.toml files): the
  file, and its top-level keys (TOML: its [tables]) in that file's section of the guide (not every
  nested key); every other file under harness/templates/ (callers, baselines, hooks, ...) by name;
- the caller templates (harness/templates/caller/): their schedules, variables and secrets;
- setup: every step and command, every setup.sh flag, every setup.env key (each is one question), every
  alert rule list entry, every dashboard and every target file of harness/azure/setup-questions.json;
- gate modes: light and full gate, the verdict names (pr-gate.yml and the caller templates) and the rollout modes
  (rollout.yml), in the guide's "Gate modes" section;
- checks (harness/config/checks.yml): every check id and every response card; the verdict's own rows
  (HX-POLICY, HX-RESULTS) and every result and verdict status (harness/lib/harnesslib/);
- alert routes (harness/config/alert-routes.yml): every wake-up and not-wake-up item id;
- Azure: every resource type a Bicep file of harness/azure/ declares;
- scripts meant for people: harness/bin/, harness/validate/ (and live/), the generators.

    python3 harness/setup-guide/inventory.py            one line per item: KIND<TAB>ID<TAB>SECTION<TAB>SOURCE
    python3 harness/setup-guide/inventory.py --json     the same as JSON
    python3 harness/setup-guide/inventory.py --summary  counts per kind
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent

# Left out on purpose. Key: (kind, id). Value: why no guide entry is needed.
# 4.0.0 wave 0 (F0): settings files whose guide entries group Q1 writes in wave 2. Q1 removes each
# line here in the same change as the guide entry; the release (REL) refuses a non-empty dict.
PENDING_GUIDE: dict[str, str] = {
    "self-improve.yml": "4.0.0 self-improvement settings; the guide section is written by group Q1 in wave 2",
    "self-improve-ignores.yml": "4.0.0 dismissed suggestions (Addendum A1); the guide section is written by group Q1 in wave 2",
    "licences.yml": "4.0.0 PR-11 licence policy (group N3); the guide section is written by group Q1 in wave 2",
    "flaky-tests.yml": "4.0.0 flaky test quarantine (HX-FLAKY, group D2); the guide section is written by group Q1 in wave 2",
}
# Files in harness/config that no team copies or edits: general facts the harness code reads from its
# own tree only (never from a repo's settings folder). The guide does not list them; each has the reason.
HARNESS_INTERNAL: dict[str, str] = {
    "tool-capabilities.yml": "4.0.0 HX-COVERAGE: general tool facts the coverage check reads from the harness tree only",
}

# 4.0.0 R1: a workflow whose guide section is still to be written (every item it brings: triggers,
# inputs, schedules, variables, secrets). Q1 writes the guide entries in wave 2 and removes the line.
PENDING_WORKFLOWS: dict[str, str] = {
    "drills.yml": "4.0.0 scheduled drills (TODO rows 29, 55); the guide section is written by group Q1 in wave 2",
    # 4.0.0 W1: the self-improvement workflow and its caller (triggers, inputs, schedule, variables,
    # secrets, environment): pending like PENDING_GUIDE; Q1 writes the guide section in wave 2 and
    # removes this entry (then every item of the workflow needs its guide entry again).
    "self-improve.yml": "4.0.0 self-improvement workflow and caller; the guide section is written by group Q1 in wave 2",
}

EXCLUDE: dict[tuple[str, str], str] = {
    ("script", "setup-job.sh"): "job-internal: every workflow job sources it to export the scanner pins",
    ("script", "notify.sh"): "job-internal: the workflows' Teams sender; people use the notify settings instead",
    ("script", "archive-digest.sh"): "job-internal: pr-gate and full-scan seal the results archive with it",
    ("script", "ai-role.sh"): "job-internal: the self-improve workflow runs one AI text role with it",
    ("script", "si-route.sh"): "job-internal: the self-improve workflow decides what a run does with it",
    ("script", "si-start-record.sh"): "job-internal: the self-improve workflow passes a start or fix between jobs with it",
    ("script", "si-parent.sh"): "job-internal: the self-improve workflow finds the commit a change is made on with it",
    ("script", "si-dependabot.sh"): "job-internal: the self-improve workflow re-runs and scans red Dependabot pull requests with it",
    # 4.0.0 W1: the caller template, pending with PENDING_WORKFLOWS (Q1 removes this line too).
    ("team-file", "self-improve.yml"): "4.0.0 self-improvement caller template; the guide entry is written by group Q1 in wave 2",
    ("script", "common.sh"): "sourced helper of the live tier runners, never run on its own",
    ("script", "azure_checks.py"): "helper of azure.sh (T4), never run on its own",
    ("script", "drill_judge.py"): "helper of drills.sh (T3), never run on its own",
    ("config-key", "version"): "schema version line of every settings file, never changed by hand",
    # 4.0.0 RB (beta releases): pending, like PENDING_GUIDE; Q1 writes the "Install and updates" channel
    # entry in wave 2 and removes this line.
    # 4.0.0 W2 (pr-gate: agent pull requests always run the full gate; HX-BOTPR and PR-10 read the agent
    # list): pending, like PENDING_GUIDE; Q1 writes the guide entries in wave 2 and removes these two lines.
    ("variable", "HARNESS_AGENT_LOGINS"): "4.0.0 agent logins (full gate, HX-BOTPR, PR-10); the guide entry is written by group Q1 in wave 2",
    ("variable", "HARNESS_FULL_DRAFT_AUTHORS"): "4.0.0 draft authors that get the full gate; the guide entry is written by group Q1 in wave 2",
    ("variable", "HARNESS_FINDING_ISSUES"): "4.0.0 the switch of finding issues and the weekly backlog report (rows 16 and 20); the guide entry is written by group Q1 in wave 2",
    ("variable", "HARNESS_SI_WRITER_LOGINS"): "4.0.0 the harness App's bot login (whose records count; HX-BOTPR rollbacks); the guide entry is written by group Q1 in wave 2",
    ("config-key", "harness_channel"): "4.0.0 updates.yml harness_channel (stable|beta); the guide entry is written by group Q1 in wave 2",
    # 4.0.0 A3 (engine cloud-agent): pending, like PENDING_GUIDE; Q1 writes the guide entries in wave 2
    # and removes these two lines.
    ("team-file", "copilot-setup-steps.yml"): "4.0.0 engine cloud-agent setup steps template; the guide entry is written by group Q1 in wave 2",
    ("team-file", "harness-self-improve.agent.md"): "4.0.0 engine cloud-agent custom agent profile template; the guide entry is written by group Q1 in wave 2",
    # 4.0.0 Z1 (Azure rules SI-1 to SI-5 and their alert-routes.yml items): pending, like PENDING_GUIDE;
    # Q1 writes the guide entries in wave 2 and removes these lines.
    ("alert-rule", "si1-guard-violation"): "4.0.0 self-improvement alert rule; the guide entry is written by group Q1 in wave 2",
    ("alert-rule", "si2-misuse"): "4.0.0 self-improvement alert rule; the guide entry is written by group Q1 in wave 2",
    ("alert-rule", "si3-cap-reached"): "4.0.0 self-improvement alert rule; the guide entry is written by group Q1 in wave 2",
    ("alert-rule", "si3-stops-this-week"): "4.0.0 self-improvement alert rule; the guide entry is written by group Q1 in wave 2",
    ("alert-rule", "si4-weekly-run-missed"): "4.0.0 self-improvement alert rule; the guide entry is written by group Q1 in wave 2",
    ("alert-rule", "si5-drill-not-blocked"): "4.0.0 self-improvement alert rule; the guide entry is written by group Q1 in wave 2",
    ("route", "SI-1"): "4.0.0 self-improvement alert route; the guide entry is written by group Q1 in wave 2",
    ("route", "SI-2"): "4.0.0 self-improvement alert route; the guide entry is written by group Q1 in wave 2",
    ("route", "SI-3"): "4.0.0 self-improvement alert route; the guide entry is written by group Q1 in wave 2",
    ("route", "SI-4"): "4.0.0 self-improvement alert route; the guide entry is written by group Q1 in wave 2",
    ("route", "SI-5"): "4.0.0 self-improvement alert route; the guide entry is written by group Q1 in wave 2",
    # 4.0.0 I1 (agent instructions): pending, like PENDING_GUIDE; Q1 writes the guide entry (agents-md --write)
    # in wave 2 and removes this line.
    ("team-file", "self-improve-agent.md"): "4.0.0 generated agent instructions block template; the guide entry is written by group Q1 in wave 2",
    # 4.0.0 N2 (startup smoke PR-10, EST-10): pending, like PENDING_GUIDE; Q1 writes the guide entries in wave 2
    # (the check doc is harness/github/pr-gate/PR-10-startup-smoke/README.md) and removes these four lines.
    ("config-key", "startup_smoke"): "4.0.0 startup smoke settings (PR-10, EST-10); the guide entry is written by group Q1 in wave 2",
    ("team-file", "App.StartupSmokeTests.csproj"): "4.0.0 startup smoke test project template; the guide entry is written by group Q1 in wave 2",
    ("team-file", "HarnessStartupSmoke.cs"): "4.0.0 startup smoke test template (harness-owned); the guide entry is written by group Q1 in wave 2",
    ("team-file", "SmokeSetup.cs"): "4.0.0 startup smoke test template (the app's settings); the guide entry is written by group Q1 in wave 2",
    # 4.0.0 Z2 (setup.sh self-improve): pending, like PENDING_GUIDE; Q1 writes the guide entries in wave 2
    # (the setup command and its keys in setup-questions.json) and removes these.
    ("setup-command", "self-improve"): "4.0.0 setup.sh self-improve; the guide entry is written by group Q1 in wave 2",
    # 4.0.0 INT-B (setup.sh self-improve flags; --repo is already in the guide for add-repo): pending, like
    # PENDING_GUIDE; Q1 writes the guide entries in wave 2 and removes these two lines.
    ("setup-flag", "--all-repos"): "4.0.0 setup.sh self-improve --all-repos; the guide entry is written by group Q1 in wave 2",
    ("setup-flag", "--live"): "4.0.0 setup.sh self-improve doctor --live; the guide entry is written by group Q1 in wave 2",
    ("setup-command", "self-improve-foundry"): "4.0.0 optional command, plan (what-if) only; the guide entry is written by group Q1 in wave 2",
    ("azure-resource", "Microsoft.CognitiveServices/accounts"): "4.0.0 self-improve-foundry (plan only); the guide entry is written by group Q1 in wave 2",
    ("azure-resource", "Microsoft.CognitiveServices/accounts/deployments"): "4.0.0 self-improve-foundry (plan only); the guide entry is written by group Q1 in wave 2",
    **{("setup-key", k): "4.0.0 setup.sh self-improve key; the guide entry is written by group Q1 in wave 2" for k in (
        "SI_REPOS", "SI_SWITCH", "SI_PROVIDER", "SI_CODE_ENGINE", "SI_START", "SI_COPILOT_CODE_REVIEW", "SI_MAX_ATTEMPTS",
        "SI_BUDGET_USD", "SI_ACTIONS_MINUTES", "SI_WALL_HOURS", "SI_REVIEW_ROUNDS", "SI_AUTO_STARTS_PER_DAY",
        "SI_AUTO_STARTS_PER_WEEK", "SI_OPEN_AGENT_PRS", "SI_SPEND_USD_PER_DAY", "SI_SPEND_USD_PER_MONTH",
        "SI_ISSUES_PER_RUN", "SI_REOPEN_COOLDOWN_DAYS", "SI_GO_AHEAD_BY", "SI_DATA_APPROVALS", "SI_STARTUP_SMOKE",
        "HARNESS_CHANNEL", "SI_FOUNDRY_ACCOUNT", "SI_FOUNDRY_MODEL", "SI_FOUNDRY_PRINCIPAL_ID") + tuple(f"SI_{r}_{f}" for r in ("CREATE_ISSUE", "REVIEW_ISSUE", "PLAN", "CODE", "REVIEW")
                                   for f in ("PROVIDER", "MODEL", "EFFORT"))},
    ("config-key", "schema_version"): "schema version line of the stack manifest, never changed by hand",
    ("input", "harness-image"): "set by the caller template to the release's pinned image; never edited",
}

TRIGGERS = ("pull_request", "push", "schedule", "workflow_call", "workflow_dispatch", "merge_group",
            "pull_request_target", "workflow_run", "release")


def _yaml():
    import yaml  # harness/requirements.txt

    return yaml


def _item(kind: str, ident: str, source: str, section: str = "") -> dict:
    return {"kind": kind, "id": ident, "section": section, "source": source}


def _rel(p: Path) -> str:
    return p.relative_to(REPO).as_posix()


def workflows() -> list[dict]:
    yaml = _yaml()
    out: list[dict] = []
    for f in sorted((REPO / ".github" / "workflows").glob("*.yml")):
        if f.name in PENDING_WORKFLOWS:
            continue
        text = f.read_text(encoding="utf-8")
        data = yaml.safe_load(text) or {}
        on = data.get("on", data.get(True)) or {}
        if isinstance(on, str):
            on = {on: None}
        elif isinstance(on, list):
            on = {t: None for t in on}
        src = _rel(f)
        out.append(_item("workflow", f.name, src))
        for trig, spec in on.items():
            out.append(_item("trigger", str(trig), src, section=f.name))
            if trig == "schedule":
                for c in spec or []:
                    out.append(_item("schedule", c["cron"], src))
            if isinstance(spec, dict):
                for name in (spec.get("inputs") or {}):
                    out.append(_item("input", name, src, section=f.name))
                for name in (spec.get("secrets") or {}):
                    out.append(_item("secret", name, src))
        for name in sorted(set(re.findall(r"\bvars\.([A-Z][A-Z0-9_]+)", text))):
            out.append(_item("variable", name, src))
        for name in sorted(set(re.findall(r"\bsecrets\.([A-Z][A-Z0-9_]+)", text))):
            if name != "GITHUB_TOKEN":
                out.append(_item("secret", name, src))
        for name in sorted(set(re.findall(r"^\s*environment:\s*(?:name:\s*)?([A-Za-z0-9_-]+)\s*$", text, re.M))):
            out.append(_item("environment", name, src))
    # The callers a product repo copies: their own schedules, variables and secrets.
    for f in sorted((REPO / "harness" / "templates" / "caller").glob("*.yml")):
        if f.name in PENDING_WORKFLOWS:
            continue
        text = f.read_text(encoding="utf-8")
        data = yaml.safe_load(text) or {}
        on = data.get("on", data.get(True)) or {}
        src = _rel(f)
        if isinstance(on, dict):
            for c in on.get("schedule") or []:
                out.append(_item("schedule", c["cron"], src))
        for name in sorted(set(re.findall(r"\bvars\.([A-Z][A-Z0-9_]+)", text))):
            out.append(_item("variable", name, src))
        for name in sorted(set(re.findall(r"\bsecrets\.([A-Z][A-Z0-9_]+)", text))):
            if name != "GITHUB_TOKEN":
                out.append(_item("secret", name, src))
    return out


def checks() -> list[dict]:
    yaml = _yaml()
    f = REPO / "harness" / "config" / "checks.yml"
    data = yaml.safe_load(f.read_text(encoding="utf-8"))
    out = []
    cards = set()
    for wf in (data.get("workflows") or {}).values():
        for c in wf.get("checks") or []:
            if c.get("planned") is True:   # 4.0.0: registered, not written yet (guide entry when it is wired)
                continue
            out.append(_item("check", c["id"], _rel(f)))
            if c.get("card"):
                cards.add(c["card"])
    # Response cards also live in harness/README.md, Response cards, as **name** (CHECK-IDS)
    readme = (REPO / "harness" / "README.md").read_text(encoding="utf-8")
    m = re.search(r"^## [0-9. ]*Response cards$(.*?)^## ", readme, re.M | re.S)
    if m:
        cards.update(re.findall(r"^\*\*([a-z][a-z0-9-]+)\*\* \(", m.group(1), re.M))
    out += [_item("card", c, "harness/config/checks.yml, harness/README.md#7-response-cards", section="cards")
            for c in sorted(cards)]
    # The verdict's own rows (not checks in checks.yml) and every result and verdict status.
    agg = REPO / "harness" / "lib" / "harnesslib" / "aggregate.py"
    atext = agg.read_text(encoding="utf-8")
    for rid in re.findall(r'^[A-Z_]+_CHECK = "([A-Z0-9-]+)"', atext, re.M):
        out.append(_item("verdict-row", rid, _rel(agg)))
    res = REPO / "harness" / "lib" / "harnesslib" / "result.py"
    m = re.search(r"^STATUSES = \(([^)]*)\)", res.read_text(encoding="utf-8"), re.M)
    statuses = set(re.findall(r'"([A-Z_]+)"', m.group(1))) if m else set()
    m = re.search(r"overall: str\s*#([^\n]*)", atext)
    statuses |= set(re.findall(r"[A-Z_]{4,}", m.group(1))) if m else set()
    out += [_item("status", st, f"{_rel(res)}, {_rel(agg)}") for st in sorted(statuses)]
    return out


def setup() -> list[dict]:
    f = REPO / "harness" / "azure" / "setup-questions.json"
    data = json.loads(f.read_text(encoding="utf-8"))
    src = _rel(f)
    out = []
    for s in data.get("steps") or []:
        out.append(_item("setup-command", s["id"], src))
    for k in data.get("keys") or []:
        out.append(_item("setup-key", k["id"], src))
    # The setup questions are keys[].question: each key above is its question.
    for rules in (data.get("rules") or {}).values():
        for r in rules:
            out.append(_item("alert-rule", r, src))
    for d in data.get("dashboards") or []:
        out.append(_item("dashboard", d["title"], src))
    for t in (data.get("targets") or {}).values():
        out.append(_item("team-file", Path(t["file"]).name, src))
    # setup.sh commands and flags from its usage header (the part before `set -euo pipefail`)
    sh = REPO / "harness" / "azure" / "setup.sh"
    head = sh.read_text(encoding="utf-8").split("set -euo pipefail", 1)[0]
    usage = head.split("# Removed in", 1)[0]
    for m in re.finditer(r"^#   ([a-z][a-z-]*)(?: \| ([a-z][a-z-]*))?\s", usage, re.M):
        for word in filter(None, m.groups()):
            out.append(_item("setup-command", word, _rel(sh)))
    for flag in sorted(set(re.findall(r"^#   (--[a-z][a-z-]*)", usage, re.M))):
        out.append(_item("setup-flag", flag, _rel(sh)))
    # de-duplicate (a command is both in the JSON and the usage text)
    seen, uniq = set(), []
    for it in out:
        key = (it["kind"], it["id"])
        if key not in seen:
            seen.add(key)
            uniq.append(it)
    return uniq


def routes() -> list[dict]:
    yaml = _yaml()
    f = REPO / "harness" / "config" / "alert-routes.yml"
    data = yaml.safe_load(f.read_text(encoding="utf-8"))
    out = []
    for sec in ("wake_up", "not_wake_up"):
        for r in data.get(sec) or []:
            out.append(_item("route", r["id"], _rel(f)))
    for p in (data.get("advisory_watch") or {}).get("page_when") or []:
        out.append(_item("route", p["name"], _rel(f)))
    for p in (data.get("advisory_watch") or {}).get("notify_when") or []:
        out.append(_item("route", p["name"], _rel(f)))
    return out


def config_files() -> list[dict]:
    yaml = _yaml()
    out: list[dict] = []
    seen: set[tuple[str, str]] = set()
    files = (sorted((REPO / "harness" / "config").glob("*.yml"))
             + sorted((REPO / "harness" / "templates" / "settings").glob("*.yml"))
             + sorted((REPO / ".harness").glob("*.yml"))
             + sorted((REPO / ".harness").glob("*.toml"))
             + [REPO / "harness" / "github" / "repo-baseline" / "baseline.toml"])
    for f in files:
        name = f.name
        if name in PENDING_GUIDE or name in HARNESS_INTERNAL:
            continue
        if ("team-file", name) not in seen:
            seen.add(("team-file", name))
            out.append(_item("team-file", name, _rel(f)))
        if f.suffix == ".toml":
            import tomllib

            for key, value in tomllib.loads(f.read_text(encoding="utf-8")).items():
                if ("config-key", f"{name}:{key}") not in seen:
                    seen.add(("config-key", f"{name}:{key}"))
                    ident = f"[{key}]" if isinstance(value, dict) else key
                    out.append(_item("config-key", ident, _rel(f), section=name))
            continue
        data = yaml.safe_load(f.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            continue
        for key in data:
            if (("config-key", f"{name}:{key}") in seen):
                continue
            seen.add(("config-key", f"{name}:{key}"))
            out.append(_item("config-key", str(key), _rel(f), section=name))
    # other files a team copies or edits
    for f in sorted((REPO / "harness" / "templates").rglob("*")):
        parts = f.relative_to(REPO / "harness" / "templates").parts
        if f.is_file() and (parts[0] != "settings" or f.suffix != ".yml"):
            key = ("team-file", f.name)
            if key not in seen:
                seen.add(key)
                out.append(_item("team-file", f.name, _rel(f)))
    for f in [REPO / "team-azure-alerts" / "README.md"]:
        if f.exists():
            out.append(_item("team-file", "team-azure-alerts/", _rel(f)))
    return out


def scripts() -> list[dict]:
    out = []
    for f in sorted((REPO / "harness" / "bin").iterdir()):
        if f.is_file():
            out.append(_item("script", f.name, _rel(f)))
    for d in (REPO / "harness" / "validate", REPO / "harness" / "validate" / "live"):
        for f in sorted(d.iterdir()):
            if f.is_file() and f.suffix in (".sh", ".py"):
                out.append(_item("script", f.name, _rel(f)))
    for p in ("harness/validate/plants/run.py", "harness/setup-guide/build.py", "harness/setup-guide/progress.py",
              "harness/setup-guide/inventory.py", "harness/azure/dashboards/build_dashboard.py",
              "harness/azure/lib/questions.py", "harness/github/repo-baseline/repo-baseline",
              "harness/github/repo-baseline/make_samples.py"):
        f = REPO / p
        if f.exists():
            out.append(_item("script", p if f.name in ("run.py",) else f.name, p))
    return out


def gate_modes() -> list[dict]:
    """The modes a pull request can run in (pr-gate.yml) and the rollout modes (rollout.yml): each in
    the guide's "Gate modes" section."""
    out = []
    pr = REPO / ".github" / "workflows" / "pr-gate.yml"
    text = pr.read_text(encoding="utf-8")
    m = re.search(r"name: Gate mode \((\w+) or (\w+)\)", text)
    if m:
        out += [_item("gate-mode", f"{w} gate", _rel(pr), section="Gate modes") for w in m.groups()]
    callers = [text] + [f.read_text(encoding="utf-8") for f in sorted((REPO / "harness" / "templates" / "caller").glob("*.yml"))]
    for v in sorted(set(re.findall(r'"([A-Z][a-z]+ verdict)"', "\n".join(callers)))):
        out.append(_item("gate-mode", v, _rel(pr), section="Gate modes"))
    ro = REPO / "harness" / "config" / "rollout.yml"
    head = ro.read_text(encoding="utf-8").split("# Modes:", 1)[-1].split("\n#\n", 1)[0]
    for mode in re.findall(r"^#   ([a-z][a-z-]*)(?::YYYY-MM-DD)?\s", head, re.M):
        out.append(_item("gate-mode", mode, _rel(ro), section="Gate modes"))
    return out


def azure_resources() -> list[dict]:
    out, seen = [], set()
    for f in sorted((REPO / "harness" / "azure").rglob("*.bicep")):
        for t in re.findall(r"^resource \w+ '([^@']+)@", f.read_text(encoding="utf-8"), re.M):
            if t.lower() not in seen:
                seen.add(t.lower())
                out.append(_item("azure-resource", t, _rel(f)))
    return out


def inventory() -> list[dict]:
    items = (workflows() + checks() + setup() + routes() + config_files() + scripts() + gate_modes()
             + azure_resources())
    seen, out = set(), []
    for it in items:
        key = (it["kind"], it["id"], it["section"])
        if key in seen or (it["kind"], it["id"]) in EXCLUDE:
            continue
        seen.add(key)
        out.append(it)
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--summary", action="store_true")
    args = ap.parse_args(argv)
    inv = inventory()
    if args.json:
        json.dump(inv, sys.stdout, indent=1)
        print()
    elif args.summary:
        counts: dict[str, int] = {}
        for it in inv:
            counts[it["kind"]] = counts.get(it["kind"], 0) + 1
        for k, n in sorted(counts.items()):
            print(f"{k}\t{n}")
        print(f"total\t{len(inv)}")
    else:
        for it in inv:
            print(f'{it["kind"]}\t{it["id"]}\t{it["section"]}\t{it["source"]}')
    return 0


if __name__ == "__main__":
    sys.exit(main())
