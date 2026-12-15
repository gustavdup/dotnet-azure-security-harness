"""The fix-it pull request comment (harness/README.md#reading-the-results).

One sticky comment per pull request, found by the hidden marker MARKER and edited in place. It
is rendered from the verdict job's verdict.json only (rows, findings, warn gates), so it never
decides anything: the `verdict` check does.

Content: the verdict line; a table of the blocking checks (what is wrong in plain language, where,
how to fix it, with a link to the job log); the checks that could not run (INFRA); then the warn
only and passed checks, collapsed. Fix text comes from harness/config/fix-hints.yml.

Safety:
- No secret values. Gitleaks findings show the rule and file:line only. A test's assertion
  message is masked (result.redact) in the sidecar and again here.
- Text from findings is escaped: no @mentions, no HTML, no table breaks.
- Fork pull requests get a read-only token: the comment goes to the job summary only, and the
  job does not fail. A 403 or 404 when writing does the same.
"""
from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

import yaml

from . import doclinks, report
from .result import redact

MARKER = "<!-- harness-verdict -->"
BOT_LOGIN = "github-actions[bot]"
MAX_PER_CHECK = 10
MAX_BODY = 60000  # GitHub's limit is 65536 characters
GHSA = re.compile(r"GHSA(?:-[0-9a-z]{4}){3}")

# pr-gate job names (the `name:` of each job) per check id. A test keeps this in step with
# .github/workflows/pr-gate.yml (the `job-status --check` arguments of each job).
CHECK_JOB = {
    "PR-04": "Secrets and private keys in code", "PR-04-KEYS": "Secrets and private keys in code",
    "PR-02": "Code security scan (injection, unsafe patterns)", "PR-02-HX": "Code security scan (injection, unsafe patterns)", "PR-05": "Code security scan (injection, unsafe patterns)",
    "PR-01": "Build, vulnerable packages and unit tests", "PR-01-CA": "Build, vulnerable packages and unit tests",
    "PR-01-MED": "Build, vulnerable packages and unit tests", "PR-06": "Build, vulnerable packages and unit tests",
    "PR-06-SEC": "Security tests (access, tenants, secrets)",
    "PR-07": "Azure infrastructure settings", "PR-07-BASICAUTH": "Azure infrastructure settings",
    "PR-09": "Pipeline safety and .NET version", "WF-01": "Pipeline safety and .NET version",
    "WF-02": "Pipeline safety and .NET version", "HX-SUPPRESS": "Pipeline safety and .NET version",
    "PR-03": "New dependencies review (needs GitHub Code Security)",
    "HX-SELFTEST": "Harness self-test (this repo only)",
    "HX-ACTIONLINT": "Harness self-test (this repo only)",
    "HX-POLICY": "Results and fix-it summary", "HX-RESULTS": "Results and fix-it summary",
}
TEST_CHECKS = ("PR-06", "PR-06-SEC")
TAMPER_REASON = "results_changed_after_seal"  # aggregate.RESULTS_TAMPERED
UNTRUSTED = ("results_not_trusted", "results_not_verified")  # aggregate.UNTRUSTED_REASON values
TEST_FALLBACK = "See the test's message; fix the code or the test."


# --------------------------------------------------------------------------- hints


@dataclass
class Hint:
    fix: str = ""
    what: str = ""
    key: str = ""
    level: str = ""  # rule | test | reason | check


@dataclass
class Hints:
    rules: dict = field(default_factory=dict)
    tests: dict = field(default_factory=dict)
    reasons: dict = field(default_factory=dict)
    checks: dict = field(default_factory=dict)
    dependabot: dict = field(default_factory=dict)

    @staticmethod
    def load(path: Path) -> "Hints":
        data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
        if not isinstance(data, dict):
            raise ValueError(f"{path}: not a mapping")
        out = Hints()
        for k in ("rules", "tests", "reasons", "checks", "dependabot"):
            sec = data.get(k) or {}
            if not isinstance(sec, dict):
                raise ValueError(f"{path}: {k} must be a mapping")
            setattr(out, k, {str(key): _entry(v) for key, v in sec.items()})
        return out

    def _get(self, table: dict, key: str, prefix: bool) -> tuple[str, Hint] | None:
        if not key:
            return None
        if key in table:
            return key, table[key]
        best = None
        for k, v in table.items():
            if k.endswith("*"):
                ok = key.startswith(k[:-1])
            elif k.startswith("*"):
                ok = key.endswith(k[1:])
            elif prefix:
                ok = key.startswith(k)
            else:
                continue
            if ok and (best is None or len(k) > len(best[0])):
                best = (k, v)
        return best

    def find(self, check: str, reason: str = "", rule: str = "", test: str = "", dependabot: bool = False) -> Hint:
        """The most specific hint: rule, test name, CHECK:reason, CHECK. At each level a
        Dependabot entry wins over the normal one."""
        short = test.split(".", 1)[1] if "." in test else ""
        tries = [("rule", self.rules, rule, False), ("test", self.tests, test, True), ("test", self.tests, short, True),
                 ("reason", self.reasons, f"{check}:{reason}" if reason else "", False), ("check", self.checks, check, False)]
        for level, table, key, prefix in tries:
            for t in ((self.dependabot, table) if dependabot else (table,)):
                got = self._get(t, key, prefix and t is table)
                if got:
                    return Hint(fix=got[1].fix, what=got[1].what, key=got[0], level=level)
        return Hint()


def _entry(v) -> Hint:
    if isinstance(v, dict):
        return Hint(fix=str(v.get("fix") or ""), what=str(v.get("what") or ""))
    return Hint(fix=str(v or ""))


# --------------------------------------------------------------------------- escaping


def esc(text, limit: int = 300) -> str:
    """Finding text for a table cell: one line, no HTML, no @mentions, no table breaks."""
    s = " ".join(str(text if text is not None else "").split())
    if len(s) > limit:
        s = s[:limit - 3] + "..."
    s = s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    s = s.replace("|", "\\|").replace("`", "'")
    return s.replace("@", "@​")


def code(text) -> str:
    s = " ".join(str(text or "").split()).replace("`", "'").replace("|", "\\|")
    return f"`{s}`" if s else ""


def _fmt(template: str, f: dict, job_link: str) -> str:
    adv = f.get("advisory") or ""
    m = GHSA.search(adv)
    vals = {"package": esc(f.get("package") or "the package", 120), "version": esc(f.get("version") or "?", 60),
            "severity": esc(f.get("severity") or "", 20), "job": job_link,
            "advisory": f"[{m.group(0)}]({adv})" if m and adv.startswith("https://") else (esc(adv, 120) or "the advisory")}
    return re.sub(r"\{(package|version|severity|advisory|job)\}", lambda x: vals[x.group(1)], template).replace("\n", " ")


# --------------------------------------------------------------------------- rendering


@dataclass
class Context:
    run_url: str = ""
    job_urls: dict = field(default_factory=dict)  # job name -> html_url
    dependabot: bool = False
    readme_url: str = "harness/README.md"
    rollout_url: str = "harness/README.md#rollout-dates"
    fork: bool = False
    # GHSA id -> {package name (lower case): [first patched versions, '' for a range with none]},
    # from the GitHub advisory database (fixed_versions). An advisory not here was not looked up.
    fixed: dict = field(default_factory=dict)
    # 3.2.1: gate runs of this pull request's workflow in the last hour (None: not counted).
    recent_runs: int | None = None


def _job_link(check: str, ctx: Context, text: str = "") -> str:
    name = CHECK_JOB.get(check, "")
    url = ctx.job_urls.get(name) or ctx.run_url
    label = text or (f"{name} job" if name else "run")
    return f"[{label}]({url})" if url else label


def _where(f: dict) -> str:
    if not f.get("file"):
        return ""
    return code(f"{f['file']}:{f['line']}" if f.get("line") else f["file"])


_LEGACY_PKG = re.compile(r"^vulnerable package (?P<package>\S+) (?P<version>\S+) (?P<id>GHSA(?:-[0-9a-z]{4}){3})")
_LEGACY_SECRET = re.compile(r"^secret \((?P<rule>[^)]+)\)")
_LEGACY_RULE = re.compile(r"^(?P<rule>(?:CA\d{4}|CKV2?_[A-Z0-9_]+|HX_[A-Z0-9_]+|[a-z][a-z0-9.-]+[a-z0-9]))(?::|$)")
_LEGACY_TEST = re.compile(r"^test (?:failed|not run \([^)]*\), skip is not pass): (?P<test>.+)$")


def normalise(f: dict) -> dict:
    """Fill rule-less findings written by an older harness (package, test name) from the message."""
    f = dict(f)
    msg = str(f.get("message") or "")
    m = _LEGACY_PKG.match(msg)
    if m and not f.get("package"):
        f.update(package=m.group("package"), version=m.group("version"),
                 advisory=f"https://github.com/advisories/{m.group('id')}")
    m = _LEGACY_TEST.match(msg)
    if m and not f.get("test"):
        f["test"] = m.group("test")
    m = _LEGACY_SECRET.match(msg) or _LEGACY_RULE.match(msg.removeprefix("(backlog) "))
    if m and not f.get("rule") and not f.get("test"):
        f["rule"] = m.group("rule")
    return f


def _finding_what(check: str, f: dict, hint: Hint, job_link: str, dependabot: bool = False, prev_assertion: str = "") -> str:
    if hint.what and hint.level == "rule":
        return _fmt(hint.what, f, job_link)
    if f.get("test"):
        a = f.get("assertion")
        if a and a == prev_assertion:
            return f"{code(f['test'])} failed: same message as above"
        failed = "not run (skip is not pass)" if "not run" in str(f.get("message", "")) else "failed"
        return f"{code(f['test'])} {failed}" + (f": {esc(redact(a), 300)}" if a else "")
    if f.get("package"):
        sev = esc(f.get("severity") or ("High or Critical" if check == "PR-01" else "Moderate" if check == "PR-01-MED" else ""), 20)
        if dependabot:
            return _fmt(f"This update brings in a package with a known {sev} vulnerability: {{package}} version {{version}} ({{advisory}})", f, job_link) + (
                f"; in {esc(f['via'], 200)}" if f.get("via") else "")
        via = f"; brought in by {esc(f['via'], 200)}" if f.get("via") else ""
        return _fmt(f"{{package}} {{version}} has a known {sev} vulnerability ({{advisory}})", f, job_link) + via
    if check in ("PR-04",) or (f.get("rule") and str(f.get("message", "")).startswith("secret (")):
        return f"Secret found by rule {code(f.get('rule') or '?')} (value not shown)"
    if f.get("rule") and check == "PR-02":
        return f"Rule {code(f['rule'])}"
    return esc(f.get("message", ""), 220)


def _check_label(r: dict, ctx: Context) -> str:
    return f"{_job_link(r['check_id'], ctx, r['check_id'])} {esc(r.get('name', ''), 80)}"


PACKAGE_CHECKS = ("PR-01", "PR-01-MED", "PR-03")
MAX_ADVISORY_LOOKUPS = 20


def _vt(v: str) -> tuple:
    return tuple(int(x) for x in re.findall(r"\d+", str(v).split("-")[0])[:4])


def fixed_versions(api, verdict: dict | None) -> dict:
    """The fixed versions of the advisories PR-01 and PR-03 name, from the GitHub advisory database
    (GET /advisories/{ghsa}, public data). A lookup that fails leaves the advisory out: its hint then
    says to read the advisory, never that there is no fix."""
    ids = []
    for r in (verdict or {}).get("rows") or []:
        if isinstance(r, dict) and r.get("check_id") in PACKAGE_CHECKS:
            for f in r.get("findings") or []:
                m = GHSA.search(str(normalise(dict(f)).get("advisory") or "")) if isinstance(f, dict) else None
                if m and m.group(0) not in ids:
                    ids.append(m.group(0))
    out: dict = {}
    for ghsa in ids[:MAX_ADVISORY_LOOKUPS]:
        try:
            st, data = api("GET", f"/advisories/{ghsa}")
        except Exception:  # noqa: BLE001 - a hint lookup never breaks the comment
            continue
        if st != 200 or not isinstance(data, dict) or not isinstance(data.get("vulnerabilities"), list):
            continue
        pkgs: dict = {}
        for v in data["vulnerabilities"]:
            name = str(((v or {}).get("package") or {}).get("name") or "").lower()
            if name:
                fp = (v or {}).get("first_patched_version")
                fp = fp.get("identifier") if isinstance(fp, dict) else fp
                pkgs.setdefault(name, []).append(str(fp or ""))
        out[ghsa] = pkgs
    return out


def fixed_in(f: dict, ctx: Context) -> str | None:
    """The version that fixes this finding's advisory: a version string, '' when the advisory has
    no fixed version for this package, None when unknown (not looked up, or no matching package)."""
    m = GHSA.search(str(f.get("advisory") or ""))
    pkgs = ctx.fixed.get(m.group(0)) if m else None
    if pkgs is None:
        return None
    fixes = pkgs.get(str(f.get("package") or "").lower())
    if fixes is None:
        return None
    cur = _vt(f.get("version") or "")
    later = sorted((x for x in fixes if x and _vt(x) and (not cur or _vt(x) > cur)), key=_vt)
    if later:
        return later[0]
    return "" if not any(fixes) else None


def _package_fix(check: str, f: dict, ctx: Context, job_link: str) -> str:
    """Fix text naming the fixed version (3.2.0); '' to use the fix-hints.yml text."""
    fx = fixed_in(f, ctx)
    if fx is None:
        return ""
    if fx == "":
        tail = "or close this update" if ctx.dependabot else "or drop the change" if check == "PR-03" else "or remove the package"
        return _fmt(f"{{advisory}} has no fixed version of {{package}} yet: add a dated {check} suppression with the GHSA id "
                    f"(harness/README.md#suppressions), {tail}.", f, job_link)
    v = esc(fx, 40)
    if ctx.dependabot:
        return _fmt(f"Fixed in {v}: update {{package}} to {v} or later instead ({{advisory}}), or close this update.", f, job_link)
    if check == "PR-03":
        return _fmt(f"Upgrade {{package}} to {v} or later (fixed in {v}, {{advisory}}), or drop the change.", f, job_link)
    return _fmt(f"Upgrade {{package}} to {v} or later (fixed in {v}, {{advisory}}), regenerate packages.lock.json "
                f"(dotnet restore --force-evaluate) and push.", f, job_link)


def _row_lines(r: dict, hints: Hints, ctx: Context) -> list[str]:
    """Table rows for one check: one per finding (at most MAX_PER_CHECK), else one for the check."""
    check, reason = r["check_id"], r.get("reason", "")
    job_link = _job_link(check, ctx)
    out = []
    findings = r.get("findings") or []
    total = max(len(findings), int(r.get("new_findings") or 0) + int(r.get("backlog_findings") or 0))
    if not findings:
        h = hints.find(check, reason, dependabot=ctx.dependabot)
        detail = esc(redact(r.get("detail") or ""), 250)
        if h.what and (h.level == "reason" or not detail):
            what = _fmt(h.what, {}, job_link)
        else:
            what = detail or esc(reason or "failed", 120)
        fix = _fmt(h.fix, {}, job_link) if h.fix else f"Open the {job_link} log."
        return [f"| {_check_label(r, ctx)} | {what} | | {fix} |"]
    last_fix, last_assertion = None, ""
    for i, f in enumerate(normalise(x) for x in findings[:MAX_PER_CHECK]):
        h = hints.find(check, reason, rule=str(f.get("rule") or ""), test=str(f.get("test") or ""), dependabot=ctx.dependabot)
        fix = _fmt(h.fix, f, job_link) if h.fix else (TEST_FALLBACK if check in TEST_CHECKS else f"Open the {job_link} log.")
        if check in PACKAGE_CHECKS and f.get("package"):
            fix = _package_fix(check, f, ctx, job_link) or fix
        shown = "as above" if fix == last_fix else fix
        last_fix = fix
        label = _check_label(r, ctx) if i == 0 else ""
        out.append(f"| {label} | {_finding_what(check, f, h, job_link, ctx.dependabot, last_assertion)} | {_where(f)} | {shown} |")
        last_assertion = str(f.get("assertion") or "")
    more = total - min(len(findings), MAX_PER_CHECK)
    if more > 0:
        out.append(f"| | +{more} more: see the {job_link} log or the run summary | | |")
    return out


def _upcoming_text(u: dict) -> str:
    from .aggregate import upcoming_text
    try:
        return upcoming_text(u)
    except (KeyError, TypeError):
        return str(u.get("check_id", ""))


def _docs(ctx: Context, verdict: dict | None, server: str, repo: str) -> None:
    """Doc links at the harness release that ran (doclinks.harness_url), not the product repo."""
    v = verdict or {}
    ctx.readme_url = doclinks.harness_url("reading-the-results", server, v.get("harness_source") or "", v.get("harness_version") or "", repo)
    ctx.rollout_url = doclinks.harness_url("rollout-dates", server, v.get("harness_source") or "", v.get("harness_version") or "", repo)


def _block_date(r: dict, warn_gates: list) -> str:
    for g in warn_gates:
        if g.get("check_id") == r["check_id"]:
            if not g.get("flip_date"):
                return "always warns (never blocks)"
            return f"blocks from {g.get('flip_date')} ({g.get('days_left')} days)"
    m = re.search(r"\d{4}-\d{2}-\d{2}", str(r.get("mode", "")))
    return f"blocks from {m.group(0)}" if m else "warn only"


def render(verdict: dict | None, hints: Hints, ctx: Context) -> str:
    lines = [MARKER]
    if not verdict:
        lines += ["### Security harness: no verdict", "",
                  "The `verdict` job did not produce its report (cancelled, or it crashed). This is not a pass.",
                  f"Open the [run]({ctx.run_url}) and re-run the failed jobs." if ctx.run_url else "Re-run the workflow."]
        return "\n".join(lines) + "\n"
    rows = [r for r in verdict.get("rows") or [] if isinstance(r, dict) and r.get("check_id")]
    results_row = next((r for r in rows if r["check_id"] == "HX-RESULTS" and r.get("outcome") == "BLOCK"), None)
    tampered = bool(results_row and results_row.get("reason") == TAMPER_REASON)
    # Checks whose job's results were refused: listed with HX-RESULTS, never as findings.
    untrusted = [r for r in rows if r.get("outcome") == "BLOCK" and r.get("reason") in UNTRUSTED]
    block = [r for r in rows if r.get("outcome") == "BLOCK" and r not in untrusted and not (tampered and r is results_row)]
    infra = [r for r in rows if r.get("outcome") == "INFRA"]
    warn = [r for r in rows if r.get("outcome") == "WARN"]
    passed = [r for r in rows if r.get("outcome") == "PASS"]
    not_running = [r for r in rows if r.get("outcome") == "NOT_CONFIGURED"]
    overall = verdict.get("overall", "")
    head = {
        "PASS": "PASS: nothing blocks this pull request",
        "FAIL": ("FAIL: the harness's results were changed by code in this pull request" if tampered else
                 f"FAIL: {len(block) + len(untrusted)} check{'s' if len(block) + len(untrusted) != 1 else ''} "
                 f"block{'' if len(block) + len(untrusted) != 1 else 's'} this pull request"),
        "INFRA": f"INFRA: {len(infra)} check{'s' if len(infra) != 1 else ''} could not run (not a pass)",
        "CONFIG_ERROR": "CONFIGURATION ERROR: the harness could not read its settings",
        "DRAFT": "DRAFT: quick checks only (not a pass)",
    }.get(overall, esc(overall or "unknown"))
    lines += [f"### Security harness: {head}", ""]
    if overall != "DRAFT" and ctx.recent_runs is not None and ctx.recent_runs >= NUDGE_RUNS:
        lines += [NUDGE_TEXT.format(n=int(ctx.recent_runs)), ""]
    not_run = [r for r in rows if r.get("outcome") == "NOT_RUN"]
    if overall == "DRAFT" or not_run:
        lines += ["Draft: quick checks only. Full checks run when marked ready for review. Mark the pull request ready for review (`gh pr ready`) to run them; "
                  "quick-check failures below still need fixing.", ""]
        if not_run:
            lines += ["Not run in a draft: " + ", ".join(f"{esc(r['check_id'], 20)} {esc(r.get('name', ''), 120)}" for r in not_run), ""]
    commit = str(verdict.get("commit") or "")[:12]
    meta = [f"Commit `{commit}`" if commit else "", f"harness {esc(verdict.get('harness_version') or '-', 20)} ({esc(verdict.get('harness_source') or 'workspace', 80)})"]
    links = [f"[run summary]({ctx.run_url})" if ctx.run_url else "", f"[how to read this]({ctx.readme_url})"]
    lines += [", ".join(m for m in meta if m) + ". " + " · ".join(x for x in links if x), ""]
    if ctx.dependabot and (block or infra):
        lines += ["This is a Dependabot update. The findings below come with the new package versions.", ""]
    upcoming = [u for u in verdict.get("upcoming_blocks") or [] if isinstance(u, dict)]
    if upcoming:
        lines += [f"**Blocks soon:** {esc(_upcoming_text(u), 300)}." for u in upcoming[:5]]
        lines += [f"Fix them before then, or move the date in rollout.yml with a reviewed change ([rollout dates]({ctx.rollout_url})).", ""]
    notes = [str(n) for n in verdict.get("rollout_notes") or []]
    if notes:
        # Mode text for gates the lock table forced (3.2.0: shown, not an error).
        lines += [f"**Mode forced:** {esc(n, 300)}." for n in notes[:5]]
        lines += [f"Change rollout.yml; 3.3.0 refuses these values ([rollout dates]({ctx.rollout_url})).", ""]
    if overall == "CONFIG_ERROR":
        lines += [f"- {esc(e)}" for e in verdict.get("errors") or []] + [""]
    if tampered:
        h = hints.find("HX-RESULTS", TAMPER_REASON)
        lines += ["**Results changed after they were sealed (blocked on purpose)**", "",
                  _fmt(h.what, {}, _job_link("HX-RESULTS", ctx)) if h.what else "Code in this pull request changed the harness's results.",
                  "", f"Fix: {_fmt(h.fix, {}, _job_link('HX-RESULTS', ctx))}" if h.fix else "", ""]
        lines += [f"- {esc(e.get('message', ''), 250)}" for e in (results_row.get("findings") or [])[:5]]
        if untrusted:
            lines += ["", "Not counted because of this (each blocks until the results are trusted again, whatever its "
                      "rollout mode): " + ", ".join(f"{_job_link(r['check_id'], ctx, r['check_id'])} {esc(r.get('name', ''), 120)}"
                                                    for r in untrusted)]
        lines.append("")
    elif untrusted:
        block = untrusted + block
    if block:
        lines += ["**Blocking**", "", "| Check | What is wrong | Where | Fix |", "|---|---|---|---|"]
        for r in block:
            lines += _row_lines(r, hints, ctx)
        lines.append("")
    if infra:
        lines += ["**Could not run** (INFRA is never a pass)", ""]
        for r in infra:
            h = hints.find(r["check_id"], r.get("reason", ""), dependabot=ctx.dependabot)
            job_link = _job_link(r["check_id"], ctx)
            what = _fmt(h.what, {}, job_link) if h.what and h.level == "reason" else esc(r.get("reason", "") or "infra", 120)
            fix = _fmt(h.fix, {}, job_link) if h.fix and h.level == "reason" else f"Open the {job_link} log and re-run the job."
            lines.append(f"- {_check_label(r, ctx)}: could not run: {what} {fix}")
            found = [normalise(x) for x in r.get("findings") or [] if isinstance(x, dict)]
            if found:
                # For a failed build: the first compile errors, so nobody has to dig in the log.
                lines += [f"  - {_where(x) or 'no file'}: {esc(x.get('message', ''), 200)}" for x in found[:5]]
                if len(found) > 5:
                    lines.append(f"  - +{len(found) - 5} more in the {_job_link(r['check_id'], ctx)} log")
        lines.append("")
    if warn:
        lines += [f"<details><summary>Warn only ({len(warn)}): these do not block yet</summary>", "",
                  "| Check | When it blocks | What is wrong | Where | Fix |", "|---|---|---|---|---|"]
        for r in warn:
            for i, row in enumerate(_row_lines(r, hints, ctx)):
                cells = row.split(" | ", 1)
                lines.append(f"{cells[0]} | {_block_date(r, verdict.get('warn_gates') or []) if i == 0 else ''} | {cells[1]}")
        lines += ["", "</details>", ""]
    if not_running:
        lines += [f"<details><summary>Not running in this repo ({len(not_running)})</summary>", ""]
        lines += report.not_running_table(not_running)
        lines += ["</details>", ""]
    if passed:
        lines += [f"<details><summary>Passed ({len(passed)})</summary>", "", "| Check | What it checks |", "|---|---|"]
        lines += [f"| {esc(r['check_id'], 20)} | {esc(r.get('name', ''), 80)} |" for r in passed]
        lines += ["", "</details>", ""]
    lines.append("This comment is updated on every push. Anyone with Copilot can also use \"Explain error\" on a failed job.")
    body = "\n".join(lines) + "\n"
    if len(body) > MAX_BODY:
        body = body[:MAX_BODY - 200] + f"\n\n(cut to fit; see the [run summary]({ctx.run_url}))\n"
    return body


# --------------------------------------------------------------------------- GitHub


def api_call(method: str, path: str, token: str, body: dict | None = None):
    """(status, parsed JSON or None) for one GitHub REST call."""
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request("https://api.github.com" + path, data=data, method=method, headers={
        "Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "harness-pr-comment",
        **({"Authorization": f"Bearer {token}"} if token else {}), **({"Content-Type": "application/json"} if data else {})})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:  # noqa: S310
            raw = r.read().decode("utf-8")
            return r.status, json.loads(raw) if raw else None
    except urllib.error.HTTPError as exc:
        return exc.code, None
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError):
        return 0, None


NUDGE_RUNS = 3
NUDGE_TEXT = ("Tip: {n} gate runs on this pull request in the last hour. While you iterate, convert it to a draft "
              "(`gh pr ready --undo`): drafts run the quick checks only. Mark it ready (`gh pr ready`) for the full gate.")


def recent_runs(api, repo: str, run_id: str, branch: str, now: datetime | None = None, pr: int | None = None,
                action: str = "") -> int | None:
    """Full gate runs of this run's workflow on this branch in the last hour, this run included
    (3.2.1 nudge). Runs from before the pull request was last marked ready (its draft runs) do not
    count, and the ready_for_review run itself never nudges. None when it cannot be read: then no
    nudge, never an error."""
    if not (repo and run_id and branch and pr) or action == "ready_for_review":
        return None
    try:
        now = now or datetime.now(timezone.utc)
        since_dt = now - timedelta(hours=1)
        st, events = api("GET", f"/repos/{repo}/issues/{int(pr)}/events?per_page=100")
        if st != 200 or not isinstance(events, list):
            return None
        ready = [str(e.get("created_at") or "") for e in events if isinstance(e, dict) and e.get("event") == "ready_for_review"]
        if ready:
            last = datetime.strptime(max(ready), "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
            since_dt = max(since_dt, last)
        st, run = api("GET", f"/repos/{repo}/actions/runs/{run_id}")
        wid = (run or {}).get("workflow_id") if st == 200 and isinstance(run, dict) else None
        if not isinstance(wid, int):
            return None
        since = since_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        st, data = api("GET", f"/repos/{repo}/actions/workflows/{wid}/runs?event=pull_request&per_page=1"
                              f"&branch={urllib.parse.quote(branch, safe='')}&created=%3E%3D{since}")
        n = (data or {}).get("total_count") if st == 200 and isinstance(data, dict) else None
        return n if isinstance(n, int) else None
    except Exception:  # noqa: BLE001 - a tip never breaks the comment
        return None


def job_urls(api, repo: str, run_id: str, attempt: str) -> dict:
    """Job name -> log URL for this run attempt (needs actions: read). {} when unavailable."""
    out: dict = {}
    for page in range(1, 4):
        st, data = api("GET", f"/repos/{repo}/actions/runs/{run_id}/attempts/{attempt}/jobs?per_page=100&page={page}")
        if st != 200 or not isinstance(data, dict):
            break
        for j in data.get("jobs") or []:
            if j.get("name") and j.get("html_url"):
                out.setdefault(j["name"], j["html_url"])
                # Called through workflow_call the job is "<caller job> / <job>".
                out.setdefault(j["name"].rsplit(" / ", 1)[-1], j["html_url"])
        if len(data.get("jobs") or []) < 100:
            break
    return out


def find_sticky(api, repo: str, pr: int) -> tuple[int, int | None]:
    """(status, id of our comment or None). Only a comment by the Actions bot that holds the marker."""
    page = 1
    while page <= 30:
        st, data = api("GET", f"/repos/{repo}/issues/{pr}/comments?per_page=100&page={page}")
        if st != 200 or not isinstance(data, list):
            return st, None
        for c in data:
            if MARKER in str(c.get("body") or "") and (c.get("user") or {}).get("login") == BOT_LOGIN:
                return 200, c.get("id")
        if len(data) < 100:
            return 200, None
        page += 1
    return 200, None


@dataclass
class Posted:
    action: str  # created | updated | summary_only
    status: int = 0
    note: str = ""


def upsert(api, repo: str, pr: int, body: str) -> Posted:
    st, cid = find_sticky(api, repo, pr)
    if st in (401, 403, 404):
        return Posted("summary_only", st, "cannot read the pull request comments with this token")
    if st != 200:
        return Posted("error", st, "could not list comments")
    if cid:
        st, _ = api("PATCH", f"/repos/{repo}/issues/comments/{cid}", {"body": body})
        action = "updated"
    else:
        st, _ = api("POST", f"/repos/{repo}/issues/{pr}/comments", {"body": body})
        action = "created"
    if st in (200, 201):
        return Posted(action, st)
    if st in (401, 403, 404):
        return Posted("summary_only", st, "the token cannot write comments (read-only token)")
    return Posted("error", st, f"comment {action[:-1]} failed")


def run(verdict_path: Path, hints_path: Path, pr: int, author: str, head_repo: str, env=os.environ, api=None,
        out: Path | None = None) -> tuple[int, str, Posted]:
    """Render, write the job summary, then post or update the comment. Returns (exit code, body, posted)."""
    repo = env.get("GITHUB_REPOSITORY", "")
    server = env.get("GITHUB_SERVER_URL", "https://github.com")
    run_id, attempt = env.get("GITHUB_RUN_ID", ""), env.get("GITHUB_RUN_ATTEMPT", "1")
    token = env.get("GH_TOKEN") or env.get("GITHUB_TOKEN", "")
    api = api or (lambda m, p, b=None: api_call(m, p, token, b))
    warnings = []
    try:
        hints = Hints.load(hints_path)
    except (OSError, ValueError, yaml.YAMLError) as exc:
        hints, _ = Hints(), warnings.append(f"fix hints not loaded ({exc}); the comment has no fix text")
    verdict = None
    try:
        verdict = json.loads(Path(verdict_path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        verdict = None
    fork = bool(head_repo) and bool(repo) and head_repo.lower() != repo.lower()
    ctx = Context(run_url=f"{server}/{repo}/actions/runs/{run_id}" if repo and run_id else "",
                  dependabot=author == "dependabot[bot]", fork=fork)
    _docs(ctx, verdict, server, repo)
    if repo and run_id and not fork:
        ctx.job_urls = job_urls(api, repo, run_id, attempt)
        ctx.recent_runs = recent_runs(api, repo, run_id, env.get("HEAD_REF", ""), pr=pr, action=env.get("PR_ACTION", ""))
    ctx.fixed = fixed_versions(api, verdict)
    body = render(verdict, hints, ctx)
    if out:
        Path(out).write_text(body, encoding="utf-8")
    summary = env.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as fh:
            fh.write(body.replace(MARKER, "", 1))
    if fork:
        posted = Posted("summary_only", 0, "fork pull request: the token is read-only, so the comment is in the job summary only")
    elif not (repo and pr):
        posted = Posted("summary_only", 0, "no repository or pull request number")
    else:
        posted = upsert(api, repo, pr, body)
    for w in warnings + ([posted.note] if posted.action == "summary_only" else []):
        print(f"::warning title=pr-comment::{w}")
    print(f"pr-comment: {posted.action} {posted.status or ''} {posted.note}".strip())
    return (1 if posted.action == "error" else 0), body, posted


def check_output(verdict_path: Path, hints_path: Path, report_path: Path | None = None, env=os.environ, api=None,
                 head_repo: str = "", author: str = "") -> tuple[str, list[str]]:
    """The same fix-it summary as the comment, for the `verdict` check run itself: written to the
    verdict job's summary (shown on the check run page) with the full report collapsed under it,
    plus one annotation per blocking or failed check (shown next to the red X). Never posts and
    never decides anything. Returns (summary markdown, annotation lines)."""
    repo = env.get("GITHUB_REPOSITORY", "")
    server = env.get("GITHUB_SERVER_URL", "https://github.com")
    run_id, attempt = env.get("GITHUB_RUN_ID", ""), env.get("GITHUB_RUN_ATTEMPT", "1")
    token = env.get("GH_TOKEN") or env.get("GITHUB_TOKEN", "")
    api = api or (lambda m, p, b=None: api_call(m, p, token, b))
    try:
        hints = Hints.load(hints_path)
    except (OSError, ValueError, yaml.YAMLError):
        hints = Hints()
    try:
        verdict = json.loads(Path(verdict_path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        verdict = None
    fork = bool(head_repo) and bool(repo) and head_repo.lower() != repo.lower()
    ctx = Context(run_url=f"{server}/{repo}/actions/runs/{run_id}" if repo and run_id else "",
                  dependabot=author == "dependabot[bot]", fork=fork)
    _docs(ctx, verdict, server, repo)
    if repo and run_id and token and not fork:
        ctx.job_urls = job_urls(api, repo, run_id, attempt)
    ctx.fixed = fixed_versions(api, verdict)
    body = render(verdict, hints, ctx).replace(MARKER, "", 1).lstrip("\n")
    body = body.replace("This comment is updated on every push.", "The same summary is the pull request comment.")
    full = ""
    if report_path and Path(report_path).is_file():
        full = Path(report_path).read_text(encoding="utf-8")
    md = body + ("\n<details><summary>Full verdict report (every check)</summary>\n\n" + full + "\n</details>\n" if full else "")
    notes: list[str] = []
    for r in (verdict or {}).get("rows") or []:
        if not isinstance(r, dict) or r.get("outcome") not in ("BLOCK", "INFRA"):
            continue
        h = hints.find(r.get("check_id", ""), r.get("reason", ""), dependabot=ctx.dependabot)
        what = "blocks this pull request" if r["outcome"] == "BLOCK" else "could not run (not a pass)"
        msg = f"{r.get('check_id')} {r.get('name', '')}: {what}. {r.get('reason', '')}"
        if h.fix and h.level == "reason":
            msg += ". Fix: " + re.sub(r"\{[a-z_]+\}", "", h.fix)
        notes.append(report.annotation("error", msg[:900], title=f"verdict: {r.get('check_id')}"))
    if verdict is None:
        notes.append(report.annotation("error", "The verdict report is missing (cancelled or crashed). This is not a pass.",
                                       title="verdict"))
    elif verdict.get("overall") == "DRAFT":
        notes.append(report.annotation("notice", "Draft: quick checks only. Full checks run when marked ready for review "
                                       "(gh pr ready). A draft verdict is never a pass.", title="verdict: draft"))
    summary = env.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as fh:
            fh.write(md)
    return md, notes
