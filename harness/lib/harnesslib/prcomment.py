"""The fix-it pull request comment (harness/README.md#reading-the-results).

One sticky comment per pull request, found by the hidden marker MARKER and edited in place. It
is rendered from the verdict job's verdict.json only (rows, findings, warn gates), so it never
decides anything: the "Final verdict" check (the caller's `verdict` job) does.

Content: the verdict line ("PASSED WITH n WARNINGS" when checks warned); a table of the blocking
checks (what is wrong in plain language, where, how to fix it, with a link to the job log); the
checks that could not run (ERROR); the warnings (open on a pass); every check grouped (Check,
Protects against, Mode, Result). Fix text comes from harness/config/fix-hints.yml. Below the latest
run, the earlier runs of the pull request, one collapsed dropdown each (3.3, "run history").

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

from . import doclinks, draftstatus, mdsafe, report
from .aggregate import LIGHT_REASON
from .result import redact

MARKER = "<!-- harness-verdict -->"
BOT_LOGIN = "github-actions[bot]"
MAX_PER_CHECK = 10
MAX_BODY = 60000  # GitHub's limit is 65536 characters
GHSA = mdsafe.GHSA_RE

# pr-gate job names (the `name:` of each job) per check id. A test keeps this in step with
# .github/workflows/pr-gate.yml (the `job-status --check` arguments of each job).
CHECK_JOB = {
    "PR-04": "Secrets and private keys in code", "PR-04-KEYS": "Secrets and private keys in code",
    "PR-02": "Code security scan (injection, unsafe patterns)", "PR-02-HX": "Code security scan (injection, unsafe patterns)", "PR-05": "Code security scan (injection, unsafe patterns)",
    "PR-01": "Build, vulnerable packages and unit tests", "PR-01-CA": "Build, vulnerable packages and unit tests",
    "PR-01-MED": "Build, vulnerable packages and unit tests", "PR-06": "Build, vulnerable packages and unit tests",
    "PR-06-SEC": "Security tests (access, tenants, secrets)",
    "PR-07": "Azure infrastructure settings", "PR-07-BASICAUTH": "Azure infrastructure settings",
    "PR-07-DOCKER": "Azure infrastructure settings",
    "PR-09": "Pipeline safety and .NET version", "WF-01": "Pipeline safety and .NET version",
    "WF-02": "Pipeline safety and .NET version", "HX-SUPPRESS": "Pipeline safety and .NET version",
    "PR-03": "New dependencies review (needs GitHub Code Security)",
    "HX-SELFTEST": "Harness self-test (this repo only)",
    "HX-ACTIONLINT": "Harness self-test (this repo only)",
    "HX-SHELLCHECK": "Harness self-test (this repo only)",
    "HX-POLICY": "Results and fix-it summary", "HX-RESULTS": "Results and fix-it summary",
    # 4.0.0
    "PR-01-JS": "npm and yarn audit (PR-01-JS)", "PR-10": "App starts (PR-10)",
    "PR-11": "Build, vulnerable packages and unit tests", "HX-BOTPR": "Pipeline safety and .NET version",
}
TEST_CHECKS = ("PR-06", "PR-06-SEC")

# The grouped check table (3.3). checks.yml `group`, `title`, `protects`, `tool` and `internal` are
# used when present; these are the fallbacks for a checks.yml without them (and a check id not in it).
GROUPS = ("Secrets", "Dependencies", "Code", "Tests", "Infrastructure", "Pipeline and exceptions")
DEFAULT_GROUP = {
    "PR-04": "Secrets", "PR-04-KEYS": "Secrets",
    "PR-01": "Dependencies", "PR-01-MED": "Dependencies", "PR-03": "Dependencies", "PR-09": "Dependencies",
    "PR-01-CA": "Code", "PR-02": "Code", "PR-02-HX": "Code", "PR-05": "Code",
    "PR-06": "Tests", "PR-06-SEC": "Tests",
    "PR-07": "Infrastructure", "PR-07-BASICAUTH": "Infrastructure", "PR-07-DOCKER": "Infrastructure",
    "WF-01": "Pipeline and exceptions", "WF-02": "Pipeline and exceptions", "HX-SUPPRESS": "Pipeline and exceptions",
    "HX-POLICY": "Pipeline and exceptions",
    "HX-RESULTS": "Pipeline and exceptions",
}
# The aggregator's own rows (not in checks.yml).
DEFAULT_TITLE = {"HX-POLICY": "Harness settings valid", "HX-RESULTS": "Result files readable and unchanged"}
DEFAULT_PROTECTS = {"HX-POLICY": "Expired or invalid suppressions, baselines and rollout settings",
                    "HX-RESULTS": "Scan results lost or changed between the scan jobs and the verdict"}
# Harness internals (checks.yml `internal`; this set when it is absent): collapsed unless one fails.
DEFAULT_INTERNAL = frozenset({"HX-SELFTEST", "HX-ACTIONLINT", "HX-SHELLCHECK", "AW-HEARTBEAT", "HX-VERSIONS"})
# Checks whose mode cannot be changed (policy.LOCKED and the aggregator's own checks).
ALWAYS_BLOCKS = frozenset({"PR-04", "PR-04-KEYS", "HX-SUPPRESS", "HX-POLICY", "HX-RESULTS"})
WARN_LABEL = "harness: warnings"
WARN_LABEL_COLOR = "fbca04"  # yellow, as repo-baseline's baseline.toml
TAMPER_REASON = "results_changed_after_seal"  # aggregate.RESULTS_TAMPERED
UNTRUSTED = ("results_not_trusted", "results_not_verified")  # aggregate.UNTRUSTED_REASON values
TEST_FALLBACK = "See the test's message; fix the code or the test."
FOOTER = "This comment is updated on every push. Anyone with Copilot can also use \"Explain error\" on a failed job."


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
        from .weaken import strict_load     # SEC11-1: fix-hints.yml is agent-writable (new-gate)
        data = strict_load(Path(path).read_text(encoding="utf-8")) or {}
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
    """Finding text for a table cell: one line, no markdown, no HTML, no @mentions, no table breaks
    (mdsafe.text; review I4)."""
    return mdsafe.text(text, limit)


def code(text, limit: int = 300) -> str:
    """A one-line code span for a file, rule id or test name (mdsafe.code)."""
    return mdsafe.code(text, limit)


def _fmt(template: str, f: dict, job_link: str) -> str:
    """A fix-hints.yml template with the finding's values filled in. Every value is escaped; the
    advisory becomes a link only when it holds a valid GHSA or CVE id, and the link is built from
    that id, never from the supplied value (review I4)."""
    adv = f.get("advisory") or ""
    if not str(f.get("version") or "").strip():
        # A tool that names no installed version (the npm and yarn audits, PR-01-JS): say nothing
        # rather than "?" (G-1).
        template = re.sub(r"[ ]*(?:version[ ]+)?\{version\}", "", template)
    vals = {"package": esc(f.get("package") or "the package", 120), "version": esc(f.get("version") or "?", 60),
            "severity": esc(f.get("severity") or "", 20), "job": job_link,
            "advisory": mdsafe.advisory_link(adv) or "the advisory"}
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
    # 3.3: the pushed commit this run checked (HEAD_SHA), and the pull request's head when the
    # comment is written ('' when unknown). They differ when a newer push is running or was cancelled.
    head_sha: str = ""
    current_head: str = ""
    # 3.3: check id -> checks.yml entry (title, protects, tool, group, internal); {} uses the fallbacks.
    checks: dict = field(default_factory=dict)
    # 3.3: "Since the run before" line for the latest run in the comment ('' for none).
    since: str = ""


def load_checks(path: Path | None) -> dict:
    """check id -> its display fields (title, protects, tool, group, internal) from the checks.yml
    registry (policy.load_registry). {} when it cannot be read: the comment then uses the fallbacks."""
    from . import policy
    try:
        reg = policy.load_registry(Path(path)) if path else None
    except (OSError, ValueError, yaml.YAMLError, policy.PolicyError):
        return {}
    out: dict = {}
    for checks in (reg.workflows.values() if reg else ()):
        for c in checks:
            # The registry's title falls back to the id: then the comment's own fallbacks apply.
            out.setdefault(c.id, {"title": c.title if c.title and c.title != c.id else "", "protects": c.protects,
                                  "tool": c.tool, "group": c.group, "internal": c.internal})
    return out


def _meta(r: dict, ctx: Context) -> dict:
    """title, protects, tool, group and internal for a verdict row: the row's own fields, then
    checks.yml, then the fallbacks (the check name, the id-to-group map)."""
    cid = r["check_id"]
    c = ctx.checks.get(cid) or {}

    def pick(key):
        v = r.get(key)
        return v if v not in (None, "") else c.get(key)
    group = str(pick("group") or DEFAULT_GROUP.get(cid) or "Other")
    internal = pick("internal")
    return {"title": str(pick("title") or DEFAULT_TITLE.get(cid) or r.get("name") or cid), "protects": str(pick("protects") or DEFAULT_PROTECTS.get(cid) or ""),
            "tool": str(pick("tool") or ""), "group": _group_label(group),
            "internal": bool(internal) if internal is not None else cid in DEFAULT_INTERNAL}


def _group_label(g: str) -> str:
    for known in GROUPS:
        if g.strip().lower() == known.lower():
            return known
    return g.strip() or "Other"


def _job_link(check: str, ctx: Context, text: str = "") -> str:
    name = CHECK_JOB.get(check, "")
    url = mdsafe.safe_url(ctx.job_urls.get(name)) or mdsafe.safe_url(ctx.run_url)
    label = text or (f"{esc(name, 60)} job" if name else "run")
    return f"[{label}]({url})" if url else label


def _where(f: dict) -> str:
    if not f.get("file"):
        return ""
    return code(f"{f['file']}:{f['line']}" if f.get("line") else f["file"])


def _finding_what(check: str, f: dict, hint: Hint, job_link: str, dependabot: bool = False, prev_assertion: str = "") -> str:
    if hint.what and hint.level == "rule":
        # A rule hint is general; a finding about one test or project names it too (G-3: the row of a
        # removed security test named neither the test nor the place).
        text = _fmt(hint.what, f, job_link)
        return f"{code(str(f['test']), 200)}: {text}" if f.get("test") else text
    if f.get("test"):
        a = f.get("assertion")
        if a and a == prev_assertion:
            return f"{code(f['test'])} failed: same message as above"
        failed = "not run (skip is not pass)" if "not run" in str(f.get("message", "")) else "failed"
        return f"{code(f['test'])} {failed}" + (f": {esc(redact(a), 300)}" if a else "")
    if f.get("package") and check == "PR-11":
        # A licence finding is not a vulnerability (G-4): its own message says the licence and the package.
        msg = str(f.get("message") or "").strip()
        return esc(redact(msg), 300) if msg else _fmt("{package} {version}: a licence the policy does not allow", f, job_link)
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
    """The plain title, linked to the job log, with the check id in small text."""
    m = _meta(r, ctx)
    return f"{_job_link(r['check_id'], ctx, esc(m['title'], 80))} <sub>{esc(r['check_id'], 20)}</sub>"


def _mode_text(r: dict) -> str:
    """Plain mode text from the verdict row's mode (policy.Gate.mode_text)."""
    mode = str(r.get("mode") or "")
    forced = " (forced)" if "forced" in mode else ""
    if r["check_id"] in ALWAYS_BLOCKS:
        return "Always blocks"
    m = re.search(r"\d{4}-\d{2}-\d{2}", mode)
    if mode.startswith("warn-until") and m:
        return f"Warns until {m.group(0)}{forced}"
    if mode.startswith("warn"):
        return f"Warn only{forced}"
    if mode.startswith("block-new"):
        return (f"Blocks new findings; existing ones from {m.group(0)}" if m else "Blocks new findings") + forced
    if mode.startswith("block"):
        return f"Blocks{forced}"
    if mode.startswith("off"):
        return "Off"
    return esc(mode or "-", 60)


def _count(r: dict) -> int:
    return max(len(r.get("findings") or []), int(r.get("new_findings") or 0) + int(r.get("backlog_findings") or 0))


LIGHT_HEAD = "Light check (base branch not in HARNESS_GATE_BRANCHES)"


def _result_text(r: dict) -> str:
    o, n = r.get("outcome"), _count(r)
    if o == "PASS":
        return "Passed"
    if o == "WARN":
        return f"Warning ({n})" if n else "Warning"
    if o == "BLOCK":
        return f"**Blocked ({n})**" if n else "**Blocked**"
    if o == "ERROR":
        return "**Could not run**"
    if o == "NOT_RUN":
        if r.get("reason") == LIGHT_REASON:
            return "Not run: light"
        return "Not run: draft" if r.get("reason") == "draft" else "**Not run**"
    if o == "NOT_CONFIGURED":
        return "Not running in this repo"
    return esc(o or "?", 30)


def grouped_table(rows: list[dict], ctx: Context) -> list[str]:
    """Every check, grouped (Secrets, Dependencies, Code, Tests, Infrastructure, Pipeline and
    exceptions): Check, Protects against, Mode, Result. Harness internals go in a collapsed list
    under it, unless one of them blocks or could not run."""
    def line(r):
        m = _meta(r, ctx)
        small = " · ".join(x for x in (esc(r["check_id"], 20), esc(m["tool"], 40)) if x)
        return f"| {esc(m['title'], 90)}<br><sub>{small}</sub> | {esc(m['protects'], 200)} | {_mode_text(r)} | {_result_text(r)} |"
    failing = ("BLOCK", "ERROR")
    shown = [r for r in rows if not _meta(r, ctx)["internal"] or r.get("outcome") in failing]
    internal = [r for r in rows if r not in shown]
    order = list(GROUPS) + sorted({_meta(r, ctx)["group"] for r in shown} - set(GROUPS))
    out = ["| Check | Protects against | Mode | Result |", "|---|---|---|---|"]
    for g in order:
        members = [r for r in shown if _meta(r, ctx)["group"] == g]
        if members:
            out.append(f"| **{esc(g, 40)}** | | | |")
            out += [line(r) for r in members]
    out.append("")
    if internal:
        ok = sum(1 for r in internal if r.get("outcome") == "PASS")
        out += [f"<details><summary>Harness internals ({len(internal)}, {ok} passed)</summary>", "",
                "| Check | Protects against | Mode | Result |", "|---|---|---|---|"] + [line(r) for r in internal]
        out += ["", "</details>", ""]
    return out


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
                m = GHSA.search(str(f.get("advisory") or "")) if isinstance(f, dict) else None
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
        return _fmt(f"{{advisory}} has no fixed version of {{package}} yet: add a dated {esc(check, 20)} suppression with the GHSA id "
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
    for i, f in enumerate(dict(x) for x in findings[:MAX_PER_CHECK]):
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


def _mode_change_lines(verdict: dict) -> list[str]:
    from .aggregate import mode_change_lines
    try:
        return mode_change_lines(verdict)
    except (AttributeError, KeyError, TypeError):
        return []


def _docs(ctx: Context, verdict: dict | None, server: str, repo: str) -> None:
    """Doc links at the harness release that ran (doclinks.harness_url), not the product repo."""
    v = verdict or {}
    ctx.readme_url = doclinks.harness_url("guide-verdict", server, v.get("harness_source") or "", v.get("harness_version") or "", repo)
    ctx.rollout_url = doclinks.harness_url("rollout-dates", server, v.get("harness_source") or "", v.get("harness_version") or "", repo)


def _block_date(r: dict, warn_gates: list) -> str:
    for g in warn_gates:
        if g.get("check_id") == r["check_id"]:
            if not g.get("flip_date"):
                return "always warns (never blocks)"
            return f"blocks from {esc(g.get('flip_date'), 20)} ({esc(g.get('days_left'), 10)} days)"
    m = re.search(r"\d{4}-\d{2}-\d{2}", str(r.get("mode", "")))
    return f"blocks from {m.group(0)}" if m else "warn only"


def _int(x, default: int) -> int:
    try:
        return int(x)
    except (TypeError, ValueError):
        return default


def warned(verdict: dict | None) -> int:
    """Number of warned checks when the verdict passed with warnings, else 0."""
    if not verdict or verdict.get("overall") != "PASS":
        return 0
    return sum(1 for r in verdict.get("rows") or [] if isinstance(r, dict) and r.get("outcome") == "WARN")


def render(verdict: dict | None, hints: Hints, ctx: Context) -> str:
    lines = [MARKER]
    if not verdict:
        lines += ["### Security harness: no verdict", "",
                  "The `verdict` job did not produce its report (cancelled, or it crashed). This is not a pass.",
                  f"Open the [run]({mdsafe.safe_url(ctx.run_url)}) and re-run the failed jobs." if mdsafe.safe_url(ctx.run_url) else "Re-run the workflow."]
        return "\n".join(lines) + "\n"
    rows = [r for r in verdict.get("rows") or [] if isinstance(r, dict) and r.get("check_id")]
    results_row = next((r for r in rows if r["check_id"] == "HX-RESULTS" and r.get("outcome") == "BLOCK"), None)
    tampered = bool(results_row and results_row.get("reason") == TAMPER_REASON)
    # Checks whose job's results were refused: listed with HX-RESULTS, never as findings.
    untrusted = [r for r in rows if r.get("outcome") == "BLOCK" and r.get("reason") in UNTRUSTED]
    block = [r for r in rows if r.get("outcome") == "BLOCK" and r not in untrusted and not (tampered and r is results_row)]
    infra = [r for r in rows if r.get("outcome") == "ERROR"]
    warn = [r for r in rows if r.get("outcome") == "WARN"]
    passed = [r for r in rows if r.get("outcome") == "PASS"]
    not_running = [r for r in rows if r.get("outcome") == "NOT_CONFIGURED"]
    overall = verdict.get("overall", "")
    n_warn = warned(verdict)
    head = {
        "PASS": (f"PASSED WITH {n_warn} WARNING{'S' if n_warn != 1 else ''}: nothing blocks yet" if n_warn else
                 "PASS: nothing blocks this pull request"),
        "FAIL": ("FAIL: the harness's results were changed by code in this pull request" if tampered else
                 f"FAIL: {len(block) + len(untrusted)} check{'s' if len(block) + len(untrusted) != 1 else ''} "
                 f"block{'' if len(block) + len(untrusted) != 1 else 's'} this pull request"),
        "ERROR": f"ERROR: {len(infra)} check{'s' if len(infra) != 1 else ''} could not run, not a pass",
        "CONFIG_ERROR": "CONFIGURATION ERROR: the harness could not read its settings",
    }.get(overall, esc(overall or "unknown"))
    not_run = [r for r in rows if r.get("outcome") == "NOT_RUN"]
    # 3.4.0: a light run (a pull request into a base outside HARNESS_GATE_BRANCHES) says so; marking it
    # ready would not run the full checks (round 2 S2).
    light = any(r.get("reason") == LIGHT_REASON for r in not_run)
    if overall == "DRAFT" or not_run:
        # 3.3 draft wording (draftstatus, the "Draft verdict" check): headline, then the next step.
        draft_msg = draftstatus.status(verdict, _int(verdict.get("exit_code"), draftstatus.EXIT_DRAFT if verdict.get("overall") == "DRAFT" else 3),
                                       LIGHT_HEAD if light else "")[2]
        head = esc(draft_msg.split(". ", 1)[0], 120)
    lines += [f"### Security harness: {head}", ""]
    # 4.0.0-beta.6: a rollout mode this pull request loosens, named first (also on a pass).
    lines += [f"**Rollout change:** {esc(t, 500)}" for t in _mode_change_lines(verdict)]
    if lines[-1].startswith("**Rollout change:**"):
        lines.append("")
    if overall != "DRAFT" and ctx.recent_runs is not None and ctx.recent_runs >= NUDGE_RUNS:
        lines += [NUDGE_TEXT.format(n=int(ctx.recent_runs)), ""]
    if overall == "DRAFT" or not_run:
        lines += [(draftstatus.LIGHT_NEXT_STEP if light else draftstatus.NEXT_STEP)
                  + (" The problems below still need fixing." if overall != "DRAFT" else ""), ""]
        if not_run:
            lines += [("Not run: light: " if light else "Not run in a draft: ") + ", ".join(f"{esc(r['check_id'], 20)} {esc(r.get('name', ''), 120)}" for r in not_run), ""]
    commit = str(ctx.head_sha or verdict.get("commit") or "")[:7]
    meta = [f"Commit {code(commit, 12)}" if commit else "", f"harness {esc(verdict.get('harness_version') or '-', 20)} ({esc(verdict.get('harness_source') or 'workspace', 80)})"]
    run_url, readme_url, rollout_url = mdsafe.safe_url(ctx.run_url), mdsafe.safe_link(ctx.readme_url), mdsafe.safe_link(ctx.rollout_url)
    links = [f"[run summary]({run_url})" if run_url else "", f"[how to read this]({readme_url})" if readme_url else ""]
    lines += [", ".join(m for m in meta if m) + ". " + " · ".join(x for x in links if x), ""]
    if ctx.head_sha and ctx.current_head and ctx.current_head != ctx.head_sha:
        lines += [f"These results are for an older commit ({esc(ctx.head_sha[:7], 7)}); a newer run is in progress or was cancelled.", ""]
    if ctx.since:
        lines += [ctx.since, ""]
    if ctx.dependabot and (block or infra):
        lines += ["This is a Dependabot update. The findings below come with the new package versions.", ""]
    upcoming = [u for u in verdict.get("upcoming_blocks") or [] if isinstance(u, dict)]
    if upcoming:
        lines += [f"**Blocks soon:** {esc(_upcoming_text(u), 300)}." for u in upcoming[:5]]
        lines += [f"Fix them before then, or move the date in rollout.yml with a reviewed change ({f'[rollout dates]({rollout_url})' if rollout_url else 'rollout dates'}).", ""]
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
                      "rollout mode): " + ", ".join(f"{_job_link(r['check_id'], ctx, esc(r['check_id'], 20))} {esc(r.get('name', ''), 120)}"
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
        lines += ["**Could not run** (ERROR is never a pass)", ""]
        for r in infra:
            h = hints.find(r["check_id"], r.get("reason", ""), dependabot=ctx.dependabot)
            job_link = _job_link(r["check_id"], ctx)
            what = _fmt(h.what, {}, job_link) if h.what and h.level == "reason" else esc(r.get("reason", "") or "infra", 120)
            fix = _fmt(h.fix, {}, job_link) if h.fix and h.level == "reason" else f"Open the {job_link} log and re-run the job."
            lines.append(f"- {_check_label(r, ctx)}: could not run: {what} {fix}")
            found = [dict(x) for x in r.get("findings") or [] if isinstance(x, dict)]
            if found:
                # For a failed build: the first compile errors, so nobody has to dig in the log.
                lines += [f"  - {_where(x) or 'no file'}: {esc(x.get('message', ''), 200)}" for x in found[:5]]
                if len(found) > 5:
                    lines.append(f"  - +{len(found) - 5} more in the {_job_link(r['check_id'], ctx)} log")
        lines.append("")
    if warn:
        # Open when the pull request passed with warnings: they are the news (3.3).
        lines += [f"<details{' open' if n_warn else ''}><summary>Warnings ({len(warn)}): these do not block yet</summary>", "",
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
    if rows:
        lines += [f"**All checks** ({len(passed)} passed of {len(rows)})", ""] + grouped_table(rows, ctx)
    lines.append(FOOTER)
    body = "\n".join(lines) + "\n"
    if len(body) > MAX_BODY:
        body = _cut(body, MAX_BODY - 200) + (f"\n\n(cut to fit; see the [run summary]({run_url}))\n" if run_url else "\n\n(cut to fit; see the run summary)\n")
    return body


# --------------------------------------------------------------------------- run history (3.3)
#
# The one comment holds the latest run in full, then each earlier run as its own collapsed
# <details>, newest first. Each run carries a hidden state line: base64 of compact JSON (run id,
# attempt, time, commit, mode, result, new and fixed counts; the latest also its finding
# fingerprints and the checks that ran). Base64 keeps finding text and "-->" out of the HTML comment;
# fingerprints are truncated hashes, never finding text. A state that does not parse means "no
# history", never an error.

STATE_TAG = "<!-- harness-state "
RUN_TAG = "<!-- harness-run "
HISTORY_TAG = "<!-- harness-history -->"
NOTES_TAG = "<!-- harness-notes -->"
COMMENT_LIMIT = 65536          # GitHub's limit for a comment body, in characters
COMMENT_BUDGET = 64000         # what this code fills, leaving room for the notes
MAX_KEYS = 200                 # finding fingerprints kept for change detection
RAN = ("PASS", "WARN", "BLOCK")
_STATE_RE = re.compile(r"<!-- harness-state ([A-Za-z0-9_=-]+) -->")
_RUN_RE = re.compile(r"<!-- harness-run ([A-Za-z0-9_=-]+) -->")
TRIM_NOTE = ("Older runs show their summary line only: one comment holds at most 65,536 characters. "
             "Each run's full report stays in its run summary.")


def _b64(d: dict) -> str:
    import base64
    return base64.urlsafe_b64encode(json.dumps(d, separators=(",", ":"), sort_keys=True).encode()).decode()


def _unb64(s: str) -> dict | None:
    import base64
    try:
        d = json.loads(base64.urlsafe_b64decode(s.encode()).decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None
    return d if isinstance(d, dict) else None


def _fp(*parts) -> str:
    import hashlib
    return hashlib.sha256("\x1f".join(str(p or "") for p in parts).encode("utf-8")).hexdigest()[:12]


def fingerprints(verdict: dict | None) -> tuple[list[str], list[str]]:
    """(finding fingerprints, ids of the checks that ran) for change detection. A finding is a
    blocking or warned item: check, rule, test, package, advisory and file, never the line (an edit
    above it would read as fixed plus new). Repeats count separately (key#2). A check that did not
    run (draft, not configured, could not run, missing or untrusted result) is left out, so a draft
    after a full run does not read as everything fixed."""
    keys, ran = [], []
    for r in (verdict or {}).get("rows") or []:
        if not isinstance(r, dict) or not r.get("check_id"):
            continue
        if r.get("outcome") not in RAN or r.get("status") == "MISSING" or r.get("reason") in UNTRUSTED + ("missing_result",):
            continue
        cid = r["check_id"]
        ran.append(cid)
        if r.get("outcome") == "PASS":
            continue
        found = [dict(f) for f in r.get("findings") or [] if isinstance(f, dict)]
        base = ([_fp(cid, f.get("rule"), f.get("test"), f.get("package"), (GHSA.search(str(f.get("advisory") or "")) or [""])[0],
                     f.get("file"), "" if f.get("rule") or f.get("test") or f.get("package") else f.get("message")) for f in found]
                or ["~" + _fp(cid, "check", r.get("reason"))[1:]])
        seen: dict = {}
        for k in base:
            seen[k] = seen.get(k, 0) + 1
            keys.append(f"{cid}:{k}" + (f"#{seen[k]}" if seen[k] > 1 else ""))
    return keys[:MAX_KEYS], ran


def changes(prev: dict | None, keys: list[str], ran: list[str]) -> tuple[int, int, int] | None:
    """(new, fixed, checks not compared) since the previous run, over the checks that ran in both.
    None when there is no previous run to compare with."""
    if not prev or not isinstance(prev.get("keys"), list) or not isinstance(prev.get("ran"), list):
        return None
    both = set(ran) & {str(x) for x in prev["ran"]}
    # A check known only as a whole on one side ("~" key: a row without findings) and by its
    # findings on the other cannot be compared finding by finding: left out.
    def level(ks):
        out: dict = {}
        for k in ks:
            c, _, h = str(k).partition(":")
            out.setdefault(c, set()).add(h.startswith("~"))
        return out
    a, b = level(keys), level(prev["keys"])
    mixed = {c for c in both if c in a and c in b and a[c] != b[c]}
    both -= mixed
    cur = {k for k in keys if k.split(":", 1)[0] in both}
    old = {str(k) for k in prev["keys"] if str(k).split(":", 1)[0] in both}
    return len(cur - old), len(old - cur), len(mixed)


def run_mode(verdict: dict | None) -> str:
    rows = (verdict or {}).get("rows") or []
    if (verdict or {}).get("overall") == "DRAFT" or any(isinstance(r, dict) and r.get("outcome") == "NOT_RUN" for r in rows):
        return "draft"
    return "full"


def run_result(verdict: dict | None) -> str:
    """The result in a few words, for a run's summary line."""
    if not verdict:
        return "no verdict"
    rows = [r for r in verdict.get("rows") or [] if isinstance(r, dict)]
    blocking = sum(1 for r in rows if r.get("outcome") == "BLOCK")
    infra = sum(1 for r in rows if r.get("outcome") == "ERROR")
    o, n = verdict.get("overall", ""), warned(verdict)
    if o == "PASS":
        return f"passed with {n} warning{'s' if n != 1 else ''}" if n else "passed"
    if o == "FAIL":
        return f"blocked ({blocking} check{'s' if blocking != 1 else ''})"
    if o == "ERROR":
        return f"could not run ({infra} check{'s' if infra != 1 else ''})"
    if o == "DRAFT":
        return "quick checks passed"
    if o == "CONFIG_ERROR":
        return "configuration error"
    return esc(o or "unknown", 30)


def _when(ts: str) -> str:
    try:
        d = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
    except ValueError:
        return ""
    return (d.astimezone(timezone.utc) if d.tzinfo else d).strftime("%Y-%m-%d %H:%M UTC")


def summary_line(st: dict) -> str:
    """time, commit, mode, result, and new and fixed findings since the run before."""
    mode = "draft (quick checks)" if st.get("mode") == "draft" else "full checks"
    parts = [_when(st.get("time", "")), f"commit {esc(str(st.get('commit') or '')[:7], 12)}" if st.get("commit") else "",
             mode, esc(st.get("result", ""), 80)]
    if st.get("new") is None:
        parts.append("first run" if st.get("first", True) else "not compared")
    else:
        parts.append(f"{int(st.get('new') or 0)} new, {int(st.get('fixed') or 0)} fixed" + _nc(st))
    return " · ".join(p for p in parts if p)


def since_line(st: dict) -> str:
    if st.get("new") is None:
        return ""
    return (f"Since the run before: {int(st['new'])} new finding{'s' if st['new'] != 1 else ''}, "
            f"{int(st.get('fixed') or 0)} fixed (checks that ran in both runs){_nc(st)}.")


def _nc(st: dict) -> str:
    n = int(st.get("nc") or 0)
    return f"; {n} check{'s' if n != 1 else ''} not compared (findings unavailable)" if n else ""


@dataclass
class Parsed:
    """An existing comment: the latest run's state and content, and the earlier runs as stored."""
    state: dict | None = None
    content: str = ""
    entries: list = field(default_factory=list)  # [(state dict, entry text)] newest first


def parse(body: str) -> Parsed:
    """Read a comment written by this module. A comment from before 3.3 (no state) has no history;
    its content is dropped, because its run id is unknown."""
    out = Parsed()
    body = str(body or "")
    m = _STATE_RE.search(body)
    if not m:
        return out
    out.state = _unb64(m.group(1))
    if out.state is None:
        return out
    head, _, hist = body[m.end():].partition(HISTORY_TAG)
    out.content = head.strip("\n")
    hist = hist.partition(NOTES_TAG)[0]
    chunks = hist.split(RUN_TAG)[1:]
    for c in chunks:
        m2 = _RUN_RE.match(RUN_TAG + c)
        st = _unb64(m2.group(1)) if m2 else None
        if st is None:
            continue
        out.entries.append((st, (RUN_TAG + c)[m2.end():].strip("\n")))
    return out


def _run_id(st: dict | None) -> tuple[int, int]:
    try:
        return int((st or {}).get("run") or 0), int((st or {}).get("attempt") or 0)
    except (TypeError, ValueError):
        return 0, 0


def _entry_full(st: dict, content: str) -> str:
    """An earlier run as a collapsed dropdown holding its content as it was."""
    lines = content.strip("\n").splitlines()
    if lines and lines[0].startswith("### Security harness:"):
        lines = lines[1:]  # the summary line says the result
    lines = [x for x in lines if not x.startswith("This comment is updated on every push")]
    text = "\n".join(lines).replace("<details open>", "<details>").strip("\n")
    return f"<details><summary>{summary_line(st)}</summary>\n\n{text}\n\n</details>"


def _entry_short(st: dict) -> str:
    link = f" · [run]({mdsafe.safe_url(st.get('url'))})" if mdsafe.safe_url(st.get("url")) else ""
    return f"- {summary_line(st)}{link}"


def _cut(text: str, n: int) -> str:
    """text cut to n characters, never inside a template tag: a cut such as "<deta" would leave a
    half tag in the comment (3.4.0 G13: the cut point moved when a link got longer)."""
    text = text[:n]
    lt = text.rfind("<")
    if lt > text.rfind(">") and "\n" not in text[lt:] and re.match(r"<[A-Za-z/!]", text[lt:] + "a"):
        text = text[:lt]
    return text


def compose(latest_state: dict, latest_content: str, entries: list) -> str:
    """The comment: the marker, the latest run in full, then the earlier runs newest first. Past
    COMMENT_BUDGET the oldest runs keep only their summary line (with a note); runs that do not fit
    even as one line are left out (with a note). Entries are (state, text) as parse() returns them."""
    head_tag = f"{MARKER}\n{STATE_TAG}{_b64(latest_state)} -->\n"
    content = latest_content.strip("\n")
    if len(head_tag) + len(content) > COMMENT_BUDGET - 2000:
        # The latest run alone near the limit: cut it (the run summary has it all), keep room for the history.
        content = _cut(content, COMMENT_BUDGET - 2000 - len(head_tag)) + "\n\n(cut to fit; see the run summary)"
    top = f"{head_tag}{content}\n"
    if not entries:
        return top
    head = f"\n{HISTORY_TAG}\n**Earlier runs** ({len(entries)}, newest first)\n\n"
    room = COMMENT_BUDGET - len(top) - len(head) - len(TRIM_NOTE) - 200
    parts, trimmed, dropped = [], False, 0
    for st, text in entries:
        full = f"{RUN_TAG}{_b64(_bare(st))} -->\n{text}\n\n"
        if not trimmed and not st.get("short") and len(full) <= room:
            parts.append(full)
            room -= len(full)
            continue
        if not st.get("short"):
            trimmed = True
        st2 = {**st, "short": True}
        short = f"{RUN_TAG}{_b64(_bare(st2))} -->\n{_entry_short(st2)}\n\n"
        if len(short) <= room:
            parts.append(short)
            room -= len(short)
        else:
            dropped += 1
    notes = []
    if trimmed or any(st.get("short") for st, _ in entries):
        notes.append(TRIM_NOTE)
    if dropped:
        notes.append(f"_Not shown: the {dropped} oldest run{'s' if dropped != 1 else ''} (size limit)._")
    body = top + head + "".join(parts).rstrip("\n") + (f"\n\n{NOTES_TAG}\n" + "\n\n".join(notes) if notes else "") + "\n"
    return body if len(body) <= COMMENT_LIMIT else body[:COMMENT_LIMIT - 100] + "\n\n(cut to fit)\n"


def new_state(verdict: dict | None, prev: dict | None, run_id: str, attempt: str, url: str, now: datetime | None = None,
              head_sha: str = "") -> dict:
    keys, ran = fingerprints(verdict)
    ch = changes(prev, keys, ran)
    ts = str((verdict or {}).get("generated_at") or "") or (now or datetime.now(timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {"v": 1, "run": str(run_id or ""), "attempt": str(attempt or "1"), "time": ts,
            "commit": str(head_sha or (verdict or {}).get("commit") or "")[:40], "mode": run_mode(verdict), "result": run_result(verdict),
            "new": ch[0] if ch else None, "fixed": ch[1] if ch else None, "nc": ch[2] if ch else 0, "url": url, "keys": keys, "ran": ran,
            "verdict": bool(verdict)}


@dataclass
class Plan:
    """What to write: skip (with the reason), or the new body."""
    skip: str = ""
    body: str = ""
    state: dict | None = None


def plan(existing: str | None, verdict: dict | None, render_latest, run_id: str, attempt: str, url: str,
         verdict_job: str = "", now: datetime | None = None, head_sha: str = "") -> Plan:
    """The cancelled-run and newer-run rules, then the new comment.

    - The verdict job was cancelled (a newer push superseded this run): write nothing.
    - The comment already shows a newer run (higher run id, or the same run at a later attempt):
      write nothing. The marker carries the run id.
    - The same run and attempt (the comment job re-ran): replace the latest in place.
    - Otherwise the latest run in the comment moves into the history, unless it had no verdict
      (a crashed run is shown while it is the latest, never kept as an earlier run).
    render_latest(state) returns the latest run's content (without the marker)."""
    if verdict_job == "cancelled":
        return Plan(skip="the verdict job was cancelled (a newer push superseded this run); the comment is left as it is")
    p = parse(existing or "")
    mine = _run_id({"run": run_id, "attempt": attempt})
    theirs = _run_id(p.state)
    if p.state and theirs > mine:
        return Plan(skip=f"the comment already shows a newer run ({theirs[0]} attempt {theirs[1]}); this run ({mine[0]}) adds nothing")
    entries = list(p.entries)
    same = bool(p.state) and theirs[0] == mine[0]
    if same:
        # The same run again (a re-run attempt): replaced in place; it keeps its new and fixed counts.
        base = None
    else:
        base = p.state if (p.state or {}).get("verdict") else None
        if base:
            entries.insert(0, (_bare(p.state), _entry_full(p.state, p.content)))
    st = new_state(verdict, base, run_id, attempt, url, now, head_sha=head_sha if re.fullmatch(r"[0-9a-f]{40}", head_sha or "") else "")
    if not verdict:
        st["new"] = st["fixed"] = None
    if same and verdict:
        st["new"], st["fixed"], st["nc"] = p.state.get("new"), p.state.get("fixed"), p.state.get("nc", 0)
    st["first"] = (p.state is None or (same and bool(p.state.get("first")))) and not entries
    return Plan(body=compose(st, render_latest(st), entries), state=st)


def _bare(st: dict) -> dict:
    """A run's state without the fingerprints (only the latest run needs them)."""
    return {k: v for k, v in st.items() if k not in ("keys", "ran")}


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


def pr_head(api, repo: str, pr: int | None) -> str:
    """The pull request's head commit now ('' when it cannot be read): a newer push since this run
    started shows the "older commit" line."""
    try:
        st, data = api("GET", f"/repos/{repo}/pulls/{int(pr)}") if pr else (0, None)
        sha = ((data or {}).get("head") or {}).get("sha") if st == 200 and isinstance(data, dict) else ""
        return sha if isinstance(sha, str) and re.fullmatch(r"[0-9a-f]{40}", sha) else ""
    except Exception:  # noqa: BLE001 - a hint line never breaks the comment
        return ""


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


def find_sticky(api, repo: str, pr: int) -> tuple[int, int | None, str]:
    """(status, id of our comment or None, its body). Only a comment by the Actions bot that holds the marker."""
    page = 1
    while page <= 30:
        st, data = api("GET", f"/repos/{repo}/issues/{pr}/comments?per_page=100&page={page}")
        if st != 200 or not isinstance(data, list):
            return st, None, ""
        for c in data:
            if MARKER in str(c.get("body") or "") and (c.get("user") or {}).get("login") == BOT_LOGIN:
                return 200, c.get("id"), str(c.get("body") or "")
        if len(data) < 100:
            return 200, None, ""
        page += 1
    return 200, None, ""


@dataclass
class Posted:
    action: str  # created | updated | summary_only | skipped | error
    status: int = 0
    note: str = ""


def upsert(api, repo: str, pr: int, make_body) -> tuple[Posted, str]:
    """Post or edit the one comment. make_body(existing body or None) returns a Plan. Returns
    (what happened, the body written or '')."""
    st, cid, existing = find_sticky(api, repo, pr)
    if st in (401, 403, 404):
        return Posted("summary_only", st, "cannot read the pull request comments with this token"), ""
    if st != 200:
        return Posted("error", st, "could not list comments"), ""
    pl = make_body(existing if cid else None)
    if pl.skip:
        return Posted("skipped", 0, pl.skip), ""
    if cid:
        st, _ = api("PATCH", f"/repos/{repo}/issues/comments/{cid}", {"body": pl.body})
        action = "updated"
    else:
        st, _ = api("POST", f"/repos/{repo}/issues/{pr}/comments", {"body": pl.body})
        action = "created"
    if st in (200, 201):
        return Posted(action, st), pl.body
    if st in (401, 403, 404):
        return Posted("summary_only", st, "the token cannot write comments (read-only token)"), ""
    return Posted("error", st, f"comment {action[:-1]} failed"), ""


def sync_label(api, repo: str, pr: int, want: bool) -> str:
    """Add the `harness: warnings` label when the pull request passed with warnings, remove it
    otherwise (only when it is there). Returns what it did; never raises. repo-baseline creates the
    label in the repo; GitHub creates a missing one (grey) when a token with write access adds it."""
    try:
        st, data = api("GET", f"/repos/{repo}/issues/{pr}/labels?per_page=100")
        if st != 200 or not isinstance(data, list):
            return f"label not read ({st})"
        has = any(isinstance(x, dict) and x.get("name") == WARN_LABEL for x in data)
        if want and not has:
            made = ""
            st, _ = api("GET", f"/repos/{repo}/labels/{urllib.parse.quote(WARN_LABEL, safe='')}")
            if st == 404:
                # Not in the repo (repo-baseline not applied yet): create it yellow, as baseline.toml does.
                st, _ = api("POST", f"/repos/{repo}/labels", {"name": WARN_LABEL, "color": WARN_LABEL_COLOR,
                                                                "description": "Harness verdict passed with warnings"})
                made = "; label created in the repo" if st in (200, 201) else f"; label not created in the repo ({st})"
            st, _ = api("POST", f"/repos/{repo}/issues/{pr}/labels", {"labels": [WARN_LABEL]})
            return ("label added" if st in (200, 201) else f"label not added ({st})") + made
        if not want and has:
            st, _ = api("DELETE", f"/repos/{repo}/issues/{pr}/labels/{urllib.parse.quote(WARN_LABEL, safe='')}")
            return "label removed" if st in (200, 204) else f"label not removed ({st})"
        return "label unchanged"
    except Exception as exc:  # noqa: BLE001 - a label never breaks the comment
        return f"label error ({type(exc).__name__})"


def run(verdict_path: Path, hints_path: Path, pr: int, author: str, head_repo: str, env=os.environ, api=None,
        out: Path | None = None, checks_path: Path | None = None) -> tuple[int, str, Posted]:
    """Render, write the job summary, then post or update the comment (with the run history) and
    the warnings label. Returns (exit code, body, posted)."""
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
                  dependabot=author == "dependabot[bot]", fork=fork,
                  checks=load_checks(checks_path or Path(hints_path).with_name("checks.yml")))
    _docs(ctx, verdict, server, repo)
    hs = env.get("HEAD_SHA", "")
    ctx.head_sha = hs if re.fullmatch(r"[0-9a-f]{40}", hs or "") else ""
    if repo and run_id and not fork:
        ctx.job_urls = job_urls(api, repo, run_id, attempt)
        ctx.recent_runs = recent_runs(api, repo, run_id, env.get("HEAD_REF", ""), pr=pr, action=env.get("PR_ACTION", ""))
        ctx.current_head = pr_head(api, repo, pr)
    ctx.fixed = fixed_versions(api, verdict)
    body = render(verdict, hints, ctx)
    verdict_job = env.get("VERDICT_JOB_RESULT", "")

    def make(existing):
        def latest(st):
            ctx.since = since_line(st)
            return render(verdict, hints, ctx).replace(MARKER, "", 1).strip("\n").replace(
                FOOTER, FOOTER.replace("on every push.", "on every push; earlier runs are listed below.", 1))
        return plan(existing, verdict, latest, run_id, attempt, ctx.run_url, verdict_job=verdict_job,
                    head_sha=env.get("HEAD_SHA", ""))

    summary = env.get("GITHUB_STEP_SUMMARY")
    if summary and verdict_job != "cancelled":
        with open(summary, "a", encoding="utf-8") as fh:
            fh.write(body.replace(MARKER, "", 1))
    if fork:
        posted = Posted("summary_only", 0, "fork pull request: the token is read-only, so the comment is in the job summary only")
    elif not (repo and pr):
        posted = Posted("summary_only", 0, "no repository or pull request number")
    else:
        posted, written = upsert(api, repo, pr, make)
        body = written or body
        if posted.action in ("created", "updated") and verdict is not None:
            note = sync_label(api, repo, pr, warned(verdict) > 0)
            print(f"pr-comment: {note}")
            if "not" in note or "error" in note:
                warnings.append(f"the {WARN_LABEL} label could not be changed: {note}")
    if out:
        Path(out).write_text(body, encoding="utf-8")
    for w in warnings + ([posted.note] if posted.action == "summary_only" else []):
        print(f"::warning title=pr-comment::{w}")
    print(f"pr-comment: {posted.action} {posted.status or ''} {posted.note}".strip())
    return (1 if posted.action == "error" else 0), body, posted


def check_output(verdict_path: Path, hints_path: Path, report_path: Path | None = None, env=os.environ, api=None,
                 head_repo: str = "", author: str = "", checks_path: Path | None = None) -> tuple[str, list[str]]:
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
                  dependabot=author == "dependabot[bot]", fork=fork,
                  checks=load_checks(checks_path or Path(hints_path).with_name("checks.yml")))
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
        if not isinstance(r, dict) or r.get("outcome") not in ("BLOCK", "ERROR"):
            continue
        h = hints.find(r.get("check_id", ""), r.get("reason", ""), dependabot=ctx.dependabot)
        what = "blocks this pull request" if r["outcome"] == "BLOCK" else "could not run (not a pass)"
        msg = f"{r.get('check_id')} {r.get('name', '')}: {what}. {r.get('reason', '')}"
        if h.fix and h.level == "reason":
            # FIX10-8: {job} is the job's plain name here (an annotation is not markdown), as the summary names it.
            job = CHECK_JOB.get(r.get("check_id", ""), "")
            fix = h.fix.replace("{job}", f"{job} job" if job else "run")
            msg += ". Fix: " + re.sub(r" ?\{[a-z_]+\}", "", fix)
        notes.append(report.annotation("error", msg[:900], title=f"verdict: {r.get('check_id')}"))
    for r in (verdict or {}).get("rows") or []:
        # 3.3: one warning per warned check, so a pass with warnings does not look like a clean pass.
        if not isinstance(r, dict) or r.get("outcome") != "WARN":
            continue
        n = _count(r)
        when = _block_date(r, (verdict or {}).get("warn_gates") or [])
        title = _meta(r, ctx)["title"]
        msg = (f"{r.get('check_id')} {title} warns: {n} finding{'s' if n != 1 else ''}; {when}. "
               f"It does not block yet; see the warnings table in the summary.") if n else (
               f"{r.get('check_id')} {title} warns ({r.get('reason', '')}); {when}. It does not block yet.")
        notes.append(report.annotation("warning", msg[:900], title=f"verdict: {r.get('check_id')} warns"))
    if verdict is None:
        notes.append(report.annotation("error", "The verdict report is missing (cancelled or crashed). This is not a pass.",
                                       title="verdict"))
    elif verdict.get("overall") == "DRAFT":
        light = any(isinstance(r, dict) and r.get("outcome") == "NOT_RUN" and r.get("reason") == LIGHT_REASON
                    for r in verdict.get("rows") or [])
        notes.append(report.annotation("notice", draftstatus.status(verdict, _int(verdict.get("exit_code"), draftstatus.EXIT_DRAFT),
                                                                    LIGHT_HEAD if light else "")[2],
                                       title=draftstatus.DRAFT_CHECK_NAME))
    summary = env.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as fh:
            fh.write(md)
    return md, notes
