"""The Full security scan (.github/workflows/full-scan.yml, harness/README.md#full-security-scan).

A manual, informational run over the whole repo: secrets in every commit of every branch and tag,
and every current-code check over the whole tree. It never blocks anything; it sizes the backlog
before the gates are switched on (rollout dates) and finds old secrets that need rotating.

Run as `python -m harnesslib.fullscan <command>`:

  cmd <harnesslib args>   run a harnesslib command (the same one the pull request gate runs) with
                          the findings list uncapped, so the report counts every finding
  secrets                 group a full-history Gitleaks report (and a scan of the current tree) by
                          secret: first commit, branches and tags, still in current code, action.
                          Reads the unredacted reports in memory; writes no secret and no hash of one
  history-baseline        write .harness/baselines/history-secrets.baseline.json from a run's
                          secrets.json, so reviewed history findings are hidden on later runs
  report                  the job summary, report.md and findings.csv from the scan jobs' files

Scanner logic stays in the gate's commands (scanners.py, the harnesslib CLI); this module only
groups, ranks and words the results.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import os
import re
import subprocess
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

import yaml

from . import mdsafe, paths, result, scanprep

SEVERITIES = ("critical", "high", "medium", "low")
# The checks the scan jobs record, by area (the same checks as the pull request gate, whole tree).
AREAS = {
    "Secrets": ("PR-04-KEYS",),
    "Dependencies": ("PR-01", "PR-01-MED"),
    "Code": ("PR-02-HX", "PR-05", "PR-02", "PR-01-CA", "HX-SHELLCHECK"),
    "Tests": ("PR-06-SEC",),
    "Infrastructure": ("PR-07", "PR-07-BASICAUTH", "PR-07-DOCKER"),
    "Pipeline and exceptions": ("HX-SUPPRESS", "WF-01", "PR-09"),
}
EXPECTED = tuple(c for checks in AREAS.values() for c in checks)
# Recorded in the harness repo only (checks.yml requires: central): a missing result is an error only when
# the harness step set HARNESS_CENTRAL=1 (from GitHub's own contexts, as the scan jobs use it).
CENTRAL_ONLY = frozenset({"HX-SHELLCHECK"})
AREA_OF = {c: a for a, checks in AREAS.items() for c in checks}
# Severity of a finding when its scanner gives none.
DEFAULT_SEVERITY = {"PR-04-KEYS": "critical", "PR-02-HX": "high", "PR-05": "high", "PR-06-SEC": "high",
                    "HX-SUPPRESS": "high", "PR-01": "high", "PR-01-MED": "medium", "PR-01-CA": "medium", "PR-02": "medium",
                    "PR-07": "medium", "PR-07-BASICAUTH": "medium", "PR-07-DOCKER": "medium", "WF-01": "medium", "PR-09": "low",
                    "HX-SHELLCHECK": "medium"}
SEMGREP_SEVERITY = {"ERROR": "high", "WARNING": "medium", "INFO": "low"}
ROTATE_NOW = "Rotate now, then remove from code"
ROTATE_IF_VALID = "Rotate if still valid; history rewrite optional"
MAX_REF_LOOKUPS = 300          # commits whose branches and tags are looked up (git for-each-ref --contains)
SUMMARY_LIMIT = 900_000        # bytes; GitHub's step summary limit is 1 MiB
SUMMARY_ROWS = 150             # finding rows per area in the summary's collapsed details


# --------------------------------------------------------------------------- cmd: the gate's commands, uncapped


def cmd_passthrough(argv: list[str]) -> int:
    """Run `python -m harnesslib <argv>` with the findings sidecar uncapped. The pull request
    comment keeps at most result.MAX_FINDINGS per check; a backlog count must see all of them."""
    from . import __main__ as cli
    result.MAX_FINDINGS = 1_000_000
    return cli.main(argv)


# --------------------------------------------------------------------------- secrets in history


def _load_gitleaks(path: Path | None) -> list[dict]:
    if not path:
        return []
    text = Path(path).read_text(encoding="utf-8")
    if not text.strip():
        # Gitleaks writes [] when it finds nothing; an empty file means it did not finish (3.3.0 fix M32).
        raise ValueError(f"{path}: the report is empty")
    data = json.loads(text)
    if not isinstance(data, list):
        raise ValueError(f"{path}: not a Gitleaks JSON report")
    return [f for f in data if isinstance(f, dict)]


def _rel(file: str) -> str:
    f = str(file or "").replace("\\", "/")
    for prefix in ("/repo/", "/src/"):
        if f.startswith(prefix):
            return f[len(prefix):]
    return f.removeprefix("./")


def _ref_names(repo: Path, commit: str) -> tuple[list[str], list[str]]:
    """(branches, tags) that contain the commit. Remote-tracking branches (the checkout's
    refs/remotes/origin/*) count as branches; origin/HEAD is left out."""
    out = subprocess.run(["git", "-C", str(repo), "for-each-ref", "--contains", commit, "--format=%(refname)",
                          "refs/heads", "refs/remotes", "refs/tags"], capture_output=True, text=True, timeout=120)
    branches, tags = set(), set()
    for ref in out.stdout.split():
        if ref.startswith("refs/tags/"):
            tags.add(ref[len("refs/tags/"):])
        elif ref.startswith("refs/remotes/"):
            name = ref[len("refs/remotes/"):].split("/", 1)[-1]
            if name != "HEAD":
                branches.add(name)
        elif ref.startswith("refs/heads/"):
            branches.add(ref[len("refs/heads/"):])
    return sorted(branches), sorted(tags)


def _git_count(repo: Path, *args) -> int:
    try:
        out = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, timeout=120)
        return len(out.stdout.split()) if "for-each-ref" in args else int(out.stdout.strip() or 0)
    except (OSError, ValueError, subprocess.SubprocessError):
        return 0


def load_baseline(path: Path | None) -> set[str]:
    if not path or not Path(path).is_file():
        return set()
    data = json.loads(Path(path).read_text(encoding="utf-8") or "{}")
    return {str(x) for x in (data.get("fingerprints") or [])}


def group_findings(history: list[dict], head: list[dict], repo: Path | None = None, baseline: set[str] | None = None,
                  ref_lookup=None) -> dict:
    """Group Gitleaks findings by secret value. history: `gitleaks git --log-opts=--all` findings;
    head: `gitleaks dir` findings on the current tree. Both unredacted: the value is used here, in
    memory, to tell occurrences of one secret apart from another, and is never written out.

    Each group: rules and type, where it was first seen (file, line, commit, date), every branch and
    tag that holds a commit adding it, whether the current tree still holds it, and the action."""
    baseline = baseline or set()
    lookup = ref_lookup or (lambda c: _ref_names(repo, c) if repo else ([], []))
    groups: dict[str, dict] = {}

    def key(f: dict) -> str:
        secret = str(f.get("Secret") or f.get("Match") or "")
        if not secret:
            # No value to group by (a Gitleaks version without the field): each finding is its own
            # group, so one baselined finding can never hide the others (3.3.0 fix M21).
            secret = "\0no-value\0" + "|".join(str(f.get(k) or "") for k in ("Fingerprint", "File", "RuleID", "StartLine", "Commit"))
        return hashlib.sha256(secret.encode("utf-8", "replace")).hexdigest()

    for f in history:
        g = groups.setdefault(key(f), {"occurrences": [], "head": []})
        g["occurrences"].append({"rule": str(f.get("RuleID") or ""), "description": str(f.get("Description") or ""),
                                 "file": _rel(f.get("File")), "line": f.get("StartLine"), "commit": str(f.get("Commit") or ""),
                                 "date": str(f.get("Date") or ""), "fingerprint": str(f.get("Fingerprint") or "")})
    for f in head:
        g = groups.setdefault(key(f), {"occurrences": [], "head": []})
        g["head"].append({"rule": str(f.get("RuleID") or ""), "description": str(f.get("Description") or ""),
                          "file": _rel(f.get("File")), "line": f.get("StartLine")})

    commits = sorted({o["commit"] for g in groups.values() for o in g["occurrences"] if o["commit"]})
    refs = {c: lookup(c) for c in commits[:MAX_REF_LOOKUPS]}
    out = []
    hidden = 0
    for g in groups.values():
        occ = sorted(g["occurrences"], key=lambda o: (o["date"], o["commit"], o["file"], o["line"] or 0))
        first = occ[0] if occ else None
        in_head = bool(g["head"])
        where = first or g["head"][0]
        fps = sorted({o["fingerprint"] for o in occ if o["fingerprint"]})
        gid = first["fingerprint"] if first and first["fingerprint"] else f"HEAD:{where['file']}:{where['rule']}:{where['line']}"
        baselined = gid in baseline or any(fp in baseline for fp in fps)
        if baselined and not in_head:
            hidden += 1
            continue
        branches, tags, unknown = set(), set(), False
        for o in occ:
            if o["commit"] in refs:
                b, t = refs[o["commit"]]
                branches |= set(b)
                tags |= set(t)
            elif o["commit"]:
                unknown = True
        rules = sorted({o["rule"] for o in occ} | {h["rule"] for h in g["head"]})
        desc = next((o["description"] for o in occ + g["head"] if o["description"]), "")
        out.append({
            "id": gid,
            "rules": rules,
            "type": desc or ", ".join(rules),
            "file": where["file"], "line": where["line"],
            "first_commit": first["commit"][:7] if first else "",
            "first_date": first["date"][:10] if first else "",
            "commits": len({o["commit"] for o in occ}),
            "files": sorted({o["file"] for o in occ} | {h["file"] for h in g["head"]}),
            "branches": sorted(branches), "tags": sorted(tags),
            "refs_not_looked_up": unknown,
            "in_head": in_head,
            "head_locations": [f"{h['file']}:{h['line']}" for h in g["head"]],
            "baselined": baselined,
            "severity": "critical" if in_head else "high",
            "action": ROTATE_NOW if in_head else ROTATE_IF_VALID,
            "fingerprints": fps,
        })
    out.sort(key=lambda s: (not s["in_head"], s["first_date"] or "9999", s["file"]))
    return {"groups": out, "hidden_by_baseline": hidden, "history_findings": len(history), "head_findings": len(head)}


def _split_tree_copies(findings: list[dict], prefix: str = "/encoded/") -> tuple[list[dict], list[dict]]:
    """(findings in copies of current tree files, findings in copies of blobs) of the encoded report."""
    tree, blobs = [], []
    for f in findings:
        rel = str(f.get("File") or "").replace("\\", "/")
        rel = rel[len(prefix):] if rel.startswith(prefix) else rel.lstrip("./")
        (tree if rel.startswith("tree/") else blobs).append(f)
    return tree, blobs


TOO_LARGE_CHECK = "secrets in large binaries"


def scan_failures(secrets: dict | None, statuses: dict) -> list[str]:
    """The parts of the scan that did not run: ERROR checks, the secrets job, binaries too large to scan."""
    failed = [c for c, s in statuses.items() if s["status"] == "ERROR"]
    if secrets is not None and "error" in secrets:
        failed = ["secrets in history"] + failed
    elif secrets and secrets.get("too_large"):
        failed = [TOO_LARGE_CHECK] + failed
    return failed


def _too_large_detail(secrets: dict) -> str:
    names = [str(p) for p in secrets.get("too_large") or []]
    shown = ", ".join(names[:10]) + (f" and {len(names) - 10} more" if len(names) > 10 else "")
    return (f"{len(names)} binary file(s) too large to scan for secrets: {shown}. Keep large binaries out of the repo "
            f"(a package feed, Git LFS, a release asset).")


def cmd_secrets(a) -> int:
    repo = Path(a.repo)
    baseline = load_baseline(Path(a.baseline) if a.baseline else None)
    not_scannable: list[str] = []
    too_large: list[str] = []
    try:
        # 4.0.0-beta.5 FR10-1: the scan-prep manifest is required. The "encoded" report is the dir scan
        # of the UTF-8 copies of every UTF-16/32 blob in history (git mode reads them as binary).
        manifest = scanprep.load_manifest(getattr(a, "prep", None))
        not_scannable = [str(p) for p in manifest.get("blocking_unreadable") or []]
        too_large = [str(p) for p in manifest.get("too_large") or []]
        history = _load_gitleaks(Path(a.history))
        head = _load_gitleaks(Path(a.head)) if a.head else []
        if getattr(a, "encoded", None):
            # FIX11-5: a copy of a file in the current tree (manifest key tree/...: a UTF-16 file with a name
            # that is not a text or source extension, a NUL-stripped binary) is in the current code, so its
            # findings count with the head scan; copies of blobs from commits are history.
            tree, blobs = _split_tree_copies(_load_gitleaks(Path(a.encoded)))
            history += scanprep.map_encoded(blobs, manifest)
            head += scanprep.map_encoded(tree, manifest)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        data = {"error": f"Gitleaks report unreadable: {str(exc)[:200]}"}
    else:
        data = group_findings(history, head, repo, baseline)
        # FIX11-5: a binary too large to scan is a part of the scan that did not run (the report fails),
        # listed by name; not_scannable (unreadable text files) stays a count in the headline.
        data["not_scannable"] = not_scannable
        data["too_large"] = too_large
        data.update({
            "commits_scanned": _git_count(repo, "rev-list", "--all", "--count"),
            "branches": _git_count(repo, "for-each-ref", "--format=%(refname)", "refs/remotes"),
            "tags": _git_count(repo, "for-each-ref", "--format=%(refname)", "refs/tags"),
            "baseline_file": a.baseline or "",
            "baseline_entries": len(baseline),
        })
    out = Path(a.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(data, indent=1) + "\n", encoding="utf-8")
    if "error" in data:
        print(f"::error title=full scan::{data['error']}")
        return 3
    # The names come from the scan-prep manifest (paths only), never from a Gitleaks finding.
    for p in not_scannable:
        print(f"::error title=file not scannable::{scanprep.safe_name(p)}: {scanprep.UNREADABLE_ADVICE}")
    for p in too_large:
        print(f"::error title=file not scannable::{scanprep.safe_name(p)}: {scanprep.TOO_LARGE_ADVICE}")
    n = len(data["groups"])
    print(f"secrets in history: {n} ({sum(g['in_head'] for g in data['groups'])} still in current code), "
          f"{data['hidden_by_baseline']} hidden by the baseline; {data['history_findings']} history findings")
    return 0


def history_baseline(secrets: dict, old: set[str] | None = None) -> dict:
    fps = set(old or set())
    for g in secrets.get("groups") or []:
        fps.add(g["id"])
        fps |= set(g.get("fingerprints") or [])
    return {"note": "Reviewed secrets in git history (Gitleaks fingerprints commit:file:rule:line). The Full security scan "
                    "hides these on later runs unless the secret is still in the current code. Each one was rotated or "
                    "judged not valid. Written by python -m harnesslib.fullscan history-baseline.",
            "created": datetime.now(timezone.utc).strftime("%Y-%m-%d"),
            "fingerprints": sorted(fps)}


def cmd_history_baseline(a) -> int:
    secrets = json.loads(Path(a.secrets).read_text(encoding="utf-8"))
    out = Path(a.out)
    old = load_baseline(out) if a.merge else set()
    data = history_baseline(secrets, old)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(data, indent=1) + "\n", encoding="utf-8")
    print(f"wrote {out}: {len(data['fingerprints'])} fingerprints. Commit it in a pull request reviewed by the security owner.")
    return 0


# --------------------------------------------------------------------------- report


def _load_yaml(p: Path) -> dict:
    try:
        return yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError):
        return {}


def _check_names(central: Path) -> dict[str, str]:
    """check id -> title of every core check (checks.yml and the core fragments: policy.load_registry, PR D)."""
    from . import policy
    try:
        reg = policy.load_registry(central / "checks.yml")
    except (OSError, policy.PolicyError):
        return {}
    return {c.id: str(c.title if c.title != c.id else (c.name or c.id)) for cs in reg.workflows.values() for c in cs}


def _gate_modes(settings: Path, central: Path) -> dict[str, str]:
    p = settings / "rollout.yml"
    doc = _load_yaml(p if p.is_file() else central / "rollout.yml")
    default = str(doc.get("default") or "block")
    modes = {}
    for cid in EXPECTED:
        g = (doc.get("gates") or {}).get(cid)
        if isinstance(g, dict) and g.get("enabled") is False:
            modes[cid] = "off"          # switched off for this repo (rollout.yml enabled: false, N4)
        elif isinstance(g, dict):
            m = str(g.get("mode") or default)
            if g.get("backlog_blocks_from"):
                m += f" (backlog blocks from {g['backlog_blocks_from']})"
            modes[cid] = m
        else:
            modes[cid] = default
    return modes


class Hints:
    """Plain-language "what to do" from harness/config/fix-hints.yml (rules, reasons, checks)."""

    def __init__(self, path: Path):
        doc = _load_yaml(path)
        self.rules = doc.get("rules") or {}
        self.reasons = doc.get("reasons") or {}
        self.checks = doc.get("checks") or {}

    @staticmethod
    def _text(v) -> str:
        return str(v.get("fix") if isinstance(v, dict) else v or "")

    def _rule(self, rule: str) -> str:
        if not rule:
            return ""
        if rule in self.rules:
            return self._text(self.rules[rule])
        best = ""
        for k, v in self.rules.items():
            k = str(k)
            if k.endswith("*") and rule.startswith(k[:-1]) and len(k) > len(best):
                best = k
            elif k.startswith("*") and rule.endswith(k[1:]) and len(k) > len(best):
                best = k
        return self._text(self.rules[best]) if best else ""

    def fix(self, check: str, rule: str = "", reason: str = "", f: dict | None = None) -> str:
        text = self._rule(rule) or self._text(self.reasons.get(f"{check}:{reason}")) or self._text(self.checks.get(check))
        f = f or {}
        for k in ("package", "version", "severity", "advisory"):
            text = text.replace("{" + k + "}", str(f.get(k) or ""))
        text = text.replace("{job}", "the scan job")
        return re.sub(r"\{[a-z_]+\}", "", text).strip()


def _raw_severities(raw_dir: Path) -> dict[str, str]:
    """rule id -> severity from the raw Semgrep and Checkov reports (the sidecar keeps no severity)."""
    sev: dict[str, str] = {}
    for p in sorted(raw_dir.rglob("semgrep.json")) if raw_dir.is_dir() else []:
        try:
            for r in json.loads(p.read_text(encoding="utf-8")).get("results") or []:
                rule = str(r.get("check_id", "")).rsplit(".", 1)[-1]
                s = SEMGREP_SEVERITY.get(str((r.get("extra") or {}).get("severity", "")).upper())
                if rule and s:
                    sev[rule] = s
        except (OSError, json.JSONDecodeError, AttributeError):
            continue
    for p in sorted(raw_dir.rglob("checkov.json")) if raw_dir.is_dir() else []:
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        for block in data if isinstance(data, list) else [data]:
            for r in ((block or {}).get("results") or {}).get("failed_checks") or []:
                s = str(r.get("severity") or "").lower()
                if r.get("check_id") and s in SEVERITIES:
                    sev[str(r["check_id"])] = s
    return sev


def _loc_only(pos) -> dict:
    return {k: pos[k] for k in ("line", "col") if isinstance(pos, dict) and isinstance(pos.get(k), int)}


def raw_semgrep(data: dict) -> dict:
    """The Semgrep report as the run artefact keeps it (3.3.0 fix M7): rule, file, place and severity.
    The matched text (extra.lines, extra.metavars, a message that interpolates them, extra.fix) is
    dropped: a p/secrets match would otherwise put the secret in a download every reader can get."""
    out = []
    for r in (data or {}).get("results") or []:
        if not isinstance(r, dict):
            continue
        ex = r.get("extra") if isinstance(r.get("extra"), dict) else {}
        out.append({"check_id": str(r.get("check_id", "")), "path": str(r.get("path", "")),
                    "start": _loc_only(r.get("start")), "end": _loc_only(r.get("end")),
                    "extra": {"severity": str(ex.get("severity", ""))}})
    errors = [{"type": str(e.get("type", "")) if isinstance(e.get("type"), str) else "error", "level": str(e.get("level", ""))}
              for e in (data or {}).get("errors") or [] if isinstance(e, dict)]
    return {"results": out, "errors": errors, "version": str((data or {}).get("version", ""))}


def raw_checkov(data):
    """The Checkov report without the scanned source (code_block), for the same reason."""
    def strip(x):
        if isinstance(x, dict):
            return {k: strip(v) for k, v in x.items() if k not in ("code_block", "evaluations")}
        if isinstance(x, list):
            return [strip(v) for v in x]
        return x
    return strip(data)


def cmd_raw(a) -> int:
    src = Path(a.report)
    try:
        data = json.loads(src.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return 0      # no report: nothing to keep (the Record step already says why)
    keep = raw_semgrep(data) if a.kind == "semgrep" else raw_checkov(data)
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    Path(a.out).write_text(json.dumps(keep, indent=1), encoding="utf-8")
    return 0


def _severity(check: str, f: dict, raw: dict[str, str]) -> str:
    s = str(f.get("severity") or "").lower()
    s = {"moderate": "medium", "informational": "low", "info": "low"}.get(s, s)
    if check == "PR-07" and str(f.get("rule") or "").startswith("HX_"):
        return "high"
    if check in ("PR-02", "PR-07") and raw.get(str(f.get("rule") or "")):
        return raw[str(f["rule"])]
    if s in SEVERITIES and check in ("PR-01", "PR-01-MED"):
        return s
    return DEFAULT_SEVERITY.get(check, "medium")


def collect_findings(results_dir: Path, findings_dir: Path, raw_dir: Path, hints: Hints, names: dict, modes: dict):
    """(rows, statuses): one row per finding of the code checks, and each check's result."""
    found, problems = result.read_dir(results_dir) if results_dir.is_dir() else ({}, [])
    raw = _raw_severities(raw_dir)
    rows, statuses = [], {}
    if problems:
        # A result file the scan could not read is a scan that could not run, not a silent gap (3.3.0 fix M20).
        statuses["result files"] = {"status": "ERROR", "reason": "result_files_unreadable", "detail": "; ".join(map(str, problems))[:400]}
    for cid in EXPECTED:
        r = found.get(cid)
        if r is None and cid in CENTRAL_ONLY and os.environ.get("HARNESS_CENTRAL", "").strip() != "1":
            continue                    # expected only when the harness step says this is the harness repo
        if r is None:
            statuses[cid] = {"status": "ERROR", "reason": "no_result", "detail": "the scan job did not record this check"}
            continue
        # The report knows three states besides a result: not configured (NOT_RUN not_configured),
        # and could not run (any other status that is not PASS, FAIL or WARN: ERROR, NOT_RUN, SKIPPED).
        # Neither may read as zero findings (3.3.0 fix M20).
        status = r.status
        if r.not_configured:
            status = "NOT_CONFIGURED"
        elif status not in ("PASS", "FAIL", "WARN"):
            status = "ERROR"
        statuses[cid] = {"status": status, "reason": r.reason if status == r.status or status == "NOT_CONFIGURED" else f"{r.status.lower()}: {r.reason}",
                         "detail": r.detail, "new": r.new_findings, "backlog": r.backlog_findings}
        if r.status not in ("FAIL", "WARN"):
            continue
        items = result.read_findings(findings_dir, cid)
        if not items:  # a failing check with no finding list (a test run with no test, a build error): one row
            items = [{"file": None, "line": None, "message": r.detail or r.reason}]
        for f in items:
            msg = str(f.get("message") or "")
            rule = str(f.get("rule") or f.get("test") or f.get("advisory") or "")
            rows.append({
                "area": AREA_OF[cid], "check": cid, "check_name": names.get(cid, cid),
                "severity": _severity(cid, f, raw),
                "file": f.get("file") or "", "line": f.get("line") or "",
                "rule": rule, "package": f.get("package") or "", "version": f.get("version") or "",
                "message": msg.removeprefix("(backlog) "),
                "in_baseline": msg.startswith("(backlog)"),
                "gate_mode": modes.get(cid, ""),
                "what_to_do": hints.fix(cid, str(f.get("rule") or ""), r.reason, f),
            })
    order = {s: i for i, s in enumerate(SEVERITIES)}
    rows.sort(key=lambda x: (order.get(x["severity"], 9), list(AREAS).index(x["area"]), EXPECTED.index(x["check"]), str(x["file"]), str(x["line"])))
    return rows, statuses


def _md(text, limit: int = 160) -> str:
    """Finding text for a table cell: escaped, one line (mdsafe.text; review I4)."""
    return mdsafe.text(text, limit)


def _loc(file, line) -> str:
    return mdsafe.code(f"{file}:{line}") if file and line else mdsafe.code(file) if file else ""


def headline(secrets: dict | None, rows: list[dict], failed: list[str]) -> str:
    parts = []
    if secrets is None or "error" in (secrets or {}):
        parts.append("secrets in history: not scanned")
    else:
        groups = secrets.get("groups") or []
        in_head = sum(1 for g in groups if g["in_head"])
        if groups:
            parts.append(f"{len(groups)} secret{'s' if len(groups) != 1 else ''} in history: {in_head} still in current code"
                         + (" (urgent)" if in_head else ""))
        else:
            parts.append("no secrets in history")
        if secrets.get("not_scannable"):
            parts.append(f"{len(secrets['not_scannable'])} file(s) no scanner can read (not UTF-8, UTF-16 or UTF-32 text)")
    if rows:
        c = Counter(r["severity"] for r in rows)
        parts.append(f"{len(rows)} code finding{'s' if len(rows) != 1 else ''}: "
                     + ", ".join(f"{c[s]} {s}" for s in SEVERITIES if c[s]))
    else:
        parts.append("no code findings")
    if failed:
        parts.append(f"{len(failed)} scan{'s' if len(failed) != 1 else ''} could not run ({', '.join(failed)})")
    text = "; ".join(parts)
    return text[0].upper() + text[1:] + "."


def do_first(secrets: dict | None, rows: list[dict], failed: list[str], limit: int = 8) -> list[str]:
    items = []
    for g in (secrets or {}).get("groups") or []:
        if g["in_head"]:
            items.append(f"**Rotate the {_md(', '.join(g['rules']), 60)} secret** in {_loc(g['file'], g['line'])} now: it is still in "
                         f"the current code. Then move it to Key Vault or a pipeline secret and remove it from the file.")
    if failed:
        items.append(f"Fix what stopped {', '.join(failed)} from running (see that job's log), then run the scan again: "
                     f"until then those checks are not counted.")
    seen = set()
    for r in rows:
        if r["severity"] not in ("critical", "high"):
            continue
        k = (r["check"], r["rule"])
        if k in seen:
            continue
        seen.add(k)
        n = sum(1 for x in rows if (x["check"], x["rule"]) == k)
        what = f"{_md(r['rule'], 60)} ({r['check']})" if r["rule"] else _md(r["check_name"], 80)
        where = f", first {_loc(r['file'], r['line'])}" if r["file"] else ""
        items.append(f"**{r['severity'].capitalize()}: {what}**, {n} place{'s' if n != 1 else ''}{where}. {_md(r['what_to_do'], 220)}")
    old = [g for g in (secrets or {}).get("groups") or [] if not g["in_head"]]
    if old:
        items.append(f"Check the {len(old)} secret{'s' if len(old) != 1 else ''} found only in old commits: rotate any that is still valid. "
                     f"Then record them in the history baseline so later runs hide them (harness/README.md#full-security-scan).")
    if rows:
        items.append("Use the counts per area below to set each gate's date in `.harness/rollout.yml` (harness/README.md#rollout-dates).")
    return items[:limit] if len(items) > limit else items


def render(secrets: dict | None, rows: list[dict], statuses: dict, meta: dict, names: dict, modes: dict,
           summary_rows: int = SUMMARY_ROWS) -> tuple[str, str]:
    """(job summary, report.md). The summary caps the detail rows; report.md has all of them."""
    failed = scan_failures(secrets, statuses)
    head = []
    head.append(f"## Full security scan: {_md(meta.get('repo') or 'this repo', 100)} at {mdsafe.code(meta.get('ref') or 'HEAD', 100)} ({_md(meta.get('sha', '')[:7], 7)})")
    head.append("")
    head.append(f"**{headline(secrets, rows, failed)}**")
    head.append("")
    sc = secrets or {}
    scope = (f"Scanned {sc.get('commits_scanned', 0)} commits on {sc.get('branches', 0)} branches and {sc.get('tags', 0)} tags "
             f"(pull request refs not included), and the whole current tree.") if secrets and "error" not in secrets else "Scanned the whole current tree."
    head.append(f"{scope} Informational: this run blocks nothing. Secret values are never shown. "
                f"{_md(meta.get('date', ''), 40)}")
    head.append("")
    head.append("### Do this first")
    head.append("")
    first = do_first(secrets, rows, failed)
    head += [f"{i}. {t}" for i, t in enumerate(first, 1)] or ["Nothing urgent. Keep the gates in block mode."]
    head.append("")

    body = []
    groups = (secrets or {}).get("groups") or []
    body.append(f"### Secrets in history ({len(groups)})")
    body.append("")
    if secrets is None or "error" in (secrets or {}):
        body.append(f"Not scanned: {_md((secrets or {}).get('error') or 'the history job did not finish', 200)}.")
    elif groups:
        body.append("| Type | First seen | First commit | Branches and tags | In current code | What to do |")
        body.append("| --- | --- | --- | --- | --- | --- |")
        for g in groups:
            refs = ", ".join(g["branches"][:5] + [f"tag {t}" for t in g["tags"][:5]])
            more = len(g["branches"]) + len(g["tags"]) - min(len(g["branches"]), 5) - min(len(g["tags"]), 5)
            refs = (refs + (f" and {more} more" if more > 0 else "")) or ("not looked up" if g["refs_not_looked_up"] else "no branch or tag")
            when = f"{_md(g['first_commit'], 40)} ({_md(g['first_date'], 40)})" if g["first_commit"] else "not in a commit diff"
            here = "**yes** " + ", ".join(_loc(*x.rsplit(":", 1)) for x in g["head_locations"][:3]) if g["in_head"] else "no"
            body.append(f"| {_md(g['type'], 80)} ({mdsafe.code(', '.join(g['rules']), 60)}) | {_loc(g['file'], g['line'])} | {when} | {_md(refs, 120)} "
                        f"| {here}{' (in the baseline)' if g['baselined'] else ''} | {g['action']} |")
    else:
        body.append("None found.")
    if secrets and secrets.get("hidden_by_baseline"):
        body.append("")
        body.append(f"{secrets['hidden_by_baseline']} reviewed secret{'s' if secrets['hidden_by_baseline'] != 1 else ''} hidden by "
                    f"{mdsafe.code(secrets.get('baseline_file') or 'the history baseline', 100)}.")
    body.append("")

    body.append(f"### Code findings by severity ({len(rows)})")
    body.append("")
    if rows:
        for sev in SEVERITIES:
            these = [r for r in rows if r["severity"] == sev]
            if not these:
                continue
            body.append(f"#### {sev.capitalize()} ({len(these)})")
            body.append("")
            body.append("| Area | Check | Finding | Count | First place | What to do |")
            body.append("| --- | --- | --- | --- | --- | --- |")
            by = defaultdict(list)
            for r in these:
                by[(r["area"], r["check"], r["rule"] or r["message"][:80])].append(r)
            for (area, check, what), rs in by.items():
                body.append(f"| {area} | {check} | {_md(what, 80)} | {len(rs)} | {_loc(rs[0]['file'], rs[0]['line'])} | {_md(rs[0]['what_to_do'], 200)} |")
            body.append("")
    else:
        body.append("None found.")
        body.append("")

    body.append("### By area (for the rollout dates)")
    body.append("")
    body.append("| Area | Check | Critical | High | Medium | Low | In a baseline | Gate now |")
    body.append("| --- | --- | --- | --- | --- | --- | --- | --- |")
    for area, checks in AREAS.items():
        for cid in checks:
            if cid in CENTRAL_ONLY and cid not in statuses:
                continue                    # the harness repo's own check: no row in a product repo's report
            rs = [r for r in rows if r["check"] == cid]
            st = statuses.get(cid, {})
            c = Counter(r["severity"] for r in rs)
            if st.get("status") == "ERROR":
                cells = "could not run | | | | "
            elif st.get("status") == "NOT_CONFIGURED":
                cells = "not configured | | | | "
            else:
                cells = " | ".join(str(c[s] or "") for s in SEVERITIES) + f" | {sum(r['in_baseline'] for r in rs) or ''}"
            body.append(f"| {area} | {cid}: {_md(names.get(cid, cid), 60)} | {cells} | {_md(modes.get(cid, ''), 60)} |")
    body.append("")

    if failed or any(s["status"] == "NOT_CONFIGURED" for s in statuses.values()):
        body.append("### Not checked")
        body.append("")
        for c in failed:
            d = statuses.get(c, {}).get("detail") or (secrets or {}).get("error") or ""
            if c == TOO_LARGE_CHECK:
                d = _too_large_detail(secrets or {})
            body.append(f"- **{_md(c, 40)}** could not run: {_md(statuses.get(c, {}).get('reason', ''), 60)} {_md(d, 200)}")
        for c, s in statuses.items():
            if s["status"] == "NOT_CONFIGURED":
                body.append(f"- {_md(c, 40)} is not configured in this repo: {_md(s.get('detail') or s.get('reason'), 200)}")
        body.append("")

    def details(limit: int | None) -> list[str]:
        out = []
        for area in AREAS:
            rs = [r for r in rows if r["area"] == area]
            if not rs:
                continue
            out.append(f"<details><summary>{area}: all {len(rs)} findings</summary>")
            out.append("")
            out.append("| Severity | Check | Where | Rule or package | Message |")
            out.append("| --- | --- | --- | --- | --- |")
            for r in rs[:limit] if limit else rs:
                pkg = f"{r['package']} {r['version']}".strip()
                out.append(f"| {_md(r['severity'], 20)} | {_md(r['check'], 30)} | {_loc(r['file'], r['line'])} | {_md(pkg or r['rule'], 80)} | "
                           f"{'(in baseline) ' if r['in_baseline'] else ''}{_md(r['message'], 160)} |")
            if limit and len(rs) > limit:
                out.append(f"| | | | | {len(rs) - limit} more in report.md and findings.csv (run artifact) |")
            out.append("")
            out.append("</details>")
            out.append("")
        return out

    foot = ["Files: `report.md` (this report, every finding), `findings.csv`, `history-secrets.baseline.json` and, when "
            "Semgrep found anything, `semgrep.baseline.json` in the run's `full-scan-report` artifact. "
            "How to use them: harness/README.md#full-security-scan."]
    summary = "\n".join(head + body + details(summary_rows) + foot) + "\n"
    if len(summary.encode("utf-8")) > SUMMARY_LIMIT:
        summary = "\n".join(head + body + ["Details are too long for the job summary: see report.md in the run artifact.", ""] + foot) + "\n"
    if len(summary.encode("utf-8")) > SUMMARY_LIMIT:
        summary = "\n".join(head + ["Too long for the job summary: see report.md in the run artifact."]) + "\n"
    report = "\n".join(head + body + details(None) + foot) + "\n"
    return summary, report


CSV_FIELDS = ("kind", "severity", "area", "check", "file", "line", "rule", "package", "version", "message", "in_baseline",
              "first_commit", "first_date", "branches", "tags", "in_current_code", "gate_mode", "what_to_do")


def findings_csv(secrets: dict | None, rows: list[dict]) -> str:
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=CSV_FIELDS, extrasaction="ignore", lineterminator="\n")
    w.writeheader()
    for g in (secrets or {}).get("groups") or []:
        w.writerow({"kind": "secret-history", "severity": g["severity"], "area": "Secrets", "check": "history",
                    "file": g["file"], "line": g["line"], "rule": " ".join(g["rules"]), "message": g["type"],
                    "in_baseline": g["baselined"], "first_commit": g["first_commit"], "first_date": g["first_date"],
                    "branches": " ".join(g["branches"]), "tags": " ".join(g["tags"]), "in_current_code": g["in_head"],
                    "what_to_do": g["action"]})
    for r in rows:
        w.writerow({"kind": "code", **r, "in_current_code": True})
    return buf.getvalue()


def cmd_report(a) -> int:
    home, settings, central = paths.home(), paths.settings_dir(), paths.central_config()
    names, modes = _check_names(central), _gate_modes(settings, central)
    hints = Hints(central / "fix-hints.yml")
    secrets = None
    if a.secrets and Path(a.secrets).is_file():
        try:
            secrets = json.loads(Path(a.secrets).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            secrets = {"error": f"secrets.json unreadable: {exc}"}
    else:
        secrets = {"error": "no secrets.json: the history job did not finish"}
    rows, statuses = collect_findings(Path(a.results), Path(a.findings), Path(a.raw), hints, names, modes)
    meta = {"repo": a.repo or os.environ.get("GITHUB_REPOSITORY", ""), "ref": a.ref or os.environ.get("GITHUB_REF_NAME", ""),
            "sha": a.sha or os.environ.get("GITHUB_SHA", ""),
            "date": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"), "harness": (home / "VERSION").read_text().strip()
            if (home / "VERSION").is_file() else ""}
    summary, report = render(secrets, rows, statuses, meta, names, modes)
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "report.md").write_text(report, encoding="utf-8")
    (out / "findings.csv").write_text(findings_csv(secrets, rows), encoding="utf-8")
    if secrets and "error" not in secrets:
        old = load_baseline(Path(a.baseline)) if a.baseline else set()
        (out / "history-secrets.baseline.json").write_text(json.dumps(history_baseline(secrets, old), indent=1) + "\n", encoding="utf-8")
    sb = Path(a.findings) / "semgrep.baseline.json"
    if sb.is_file():
        (out / "semgrep.baseline.json").write_text(sb.read_text(encoding="utf-8"), encoding="utf-8")
    step = os.environ.get("GITHUB_STEP_SUMMARY")
    if step:
        with open(step, "a", encoding="utf-8") as fh:
            fh.write(summary)
    failed = scan_failures(secrets, statuses)
    print(headline(secrets, rows, failed))
    for c in failed:
        print(f"::error title=full scan::{c} could not run; the scan is incomplete (see that job's log)")
    return 1 if failed else 0


# --------------------------------------------------------------------------- CLI


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv[:1] == ["cmd"]:
        return cmd_passthrough(argv[1:])
    ap = argparse.ArgumentParser(prog="python -m harnesslib.fullscan", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("cmd", help="run a harnesslib command with the findings list uncapped")
    s = sub.add_parser("secrets", help="group full-history Gitleaks findings by secret (values never written)")
    s.add_argument("--history", required=True, help="gitleaks git --log-opts=--all JSON report, unredacted")
    s.add_argument("--head", help="gitleaks dir JSON report of the current tree, unredacted")
    s.add_argument("--repo", default=".")
    s.add_argument("--baseline", help="history-secrets.baseline.json (reviewed findings to hide)")
    s.add_argument("--prep", help="the scan-prep manifest (required: without it the secrets part is not scanned)")
    s.add_argument("--encoded", help="gitleaks dir JSON report of scan-prep's UTF-8 copies of UTF-16/32 blobs in history")
    s.add_argument("--out", required=True)
    s.set_defaults(fn=cmd_secrets)
    s = sub.add_parser("history-baseline", help="write the history baseline from a run's secrets.json")
    s.add_argument("--secrets", required=True)
    s.add_argument("--out", required=True)
    s.add_argument("--merge", action="store_true", help="keep the fingerprints already in --out")
    s.set_defaults(fn=cmd_history_baseline)
    s = sub.add_parser("raw", help="keep a scanner report for the artefact without the matched text")
    s.add_argument("--kind", required=True, choices=["semgrep", "checkov"])
    s.add_argument("--report", required=True)
    s.add_argument("--out", required=True)
    s.set_defaults(fn=cmd_raw)
    s = sub.add_parser("report", help="job summary, report.md and findings.csv")
    s.add_argument("--results", required=True)
    s.add_argument("--findings", required=True)
    s.add_argument("--raw", required=True)
    s.add_argument("--secrets")
    s.add_argument("--baseline", help="the history baseline in use (merged into the proposed one)")
    s.add_argument("--out", required=True)
    s.add_argument("--repo", default="")
    s.add_argument("--ref", default="")
    s.add_argument("--sha", default="")
    s.set_defaults(fn=cmd_report)
    a = ap.parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
