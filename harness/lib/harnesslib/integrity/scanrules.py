"""The sentinel's scanner-rule comparison (beta.5, PR C; V4). Base code; the pull request gives data only.

Gitleaks, Semgrep and Checkov run from the BASE branch's pinned images (never the pull request's pins:
a scanner version bump is not compared here; the release suite's Docker gate scenarios cover that, S-e)
over one fixed corpus (validate/sentinel/scan-corpus/make_corpus.py, from base), twice: once with the
base tree's rule files and once with the pull request's. Every container:

    docker run --rm --network none --read-only --tmpfs /tmp -e HOME=/tmp --cap-drop ALL
               --security-opt no-new-privileges --pids-limit 512 --memory 2g --user <the runner's own uid:gid>
               -v <corpus>:/src:ro -v <tree>/harness/github/pr-gate:/harness/github/pr-gate:ro <image> ...

The rules are mounted at /harness/github/pr-gate, where the gate mounts them, because the harness
gitleaks.toml extends `/harness/github/pr-gate/PR-04-gitleaks/default/gitleaks.toml` by that absolute path.

| Scan            | Run                                                                              | Key |
|-----------------|----------------------------------------------------------------------------------|-----|
| gitleaks        | dir /src, the harness gitleaks.toml (as the gate)                                 | (RuleID, File, StartLine) |
| gitleaks-default| dir /src, the vendored default/gitleaks.toml alone                                | (RuleID, File, StartLine) |
| semgrep         | the two local rule folders only (registry packs need the network and no pull request changes them) | (rule id, path, start line) |
| checkov         | -d /src --framework bicep arm, the harness custom checks (head's run in this container only) | (check_id, file_path, resource) |

- Gitleaks runs as the gate does: `--ignore-gitleaks-allow` and an empty ignore file. The gate never
  reads a .gitleaksignore (HX-SUPPRESS fails on one), so none is applied here either.
- Each side's semgrep.baseline.json (fingerprints) and checkov.baseline.json are applied as data, by
  base code (copies of the gate's scanners.finding_fingerprint and checkov_baseline_keys_text, below): a baseline entry a pull
  request adds that hides a corpus finding is a weakening.
- Weaker: a base key missing on head, or a head ERROR where base had keys. Head keys base lacks are
  "stricter" and are listed. A base scan that fails or finds nothing is ERROR: the corpus must give
  every scan something to lose.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path


# ---- three helpers of the gate's scanners.py, copied so the Integrity lock's import closure stays the
# integrity package (scanners.py pulls in most of harnesslib). test_400_b5c_scanrules checks that each
# copy gives the same answer as the original, so a change to the gate's version fails a test here.

SEMGREP_IGNORE_TEXT = "# Written by the harness before the scan: no default ignore list (3.3.0 fix A2).\n"
_NO_LINES = {"", "requires login"}


def _fingerprint(rule: str, path: str, lines: str) -> str:
    norm = re.sub(r"\s+", " ", lines or "").strip()
    return hashlib.sha256(f"{rule}|{path}|{norm}".encode()).hexdigest()[:24]


def _norm_code(code: str) -> str:
    return re.sub(r"\s+", " ", code or "").strip()


def finding_fingerprint(r: dict, read_source=None) -> str:
    """scanners.finding_fingerprint: the fingerprint a semgrep.baseline.json entry names."""
    rule = str(r.get("check_id", "")).rsplit(".", 1)[-1]
    path = str(r.get("path"))
    code = ""
    text = read_source(path) if read_source else ""
    start, end = (r.get("start") or {}).get("line"), (r.get("end") or {}).get("line")
    nth = 0
    if text and isinstance(start, int):
        lines = text.splitlines()
        end = end if isinstance(end, int) and end >= start else start
        code = "\n".join(lines[start - 1:end])
        want, size = _norm_code(code), end - start + 1
        if want:
            nth = sum(1 for i in range(0, start - 1) if _norm_code("\n".join(lines[i:i + size])) == want)
    if not code.strip():
        extra = str((r.get("extra") or {}).get("lines") or "")
        code = "" if extra.strip() in _NO_LINES else extra
    return _fingerprint(rule, path, code + (f"#{nth}" if nth else ""))


def checkov_baseline_keys_text(text: str | None) -> set:
    """scanners.checkov_baseline_keys_text: (file, resource, check id) of each baselined finding."""
    try:
        data = json.loads(text or "")
    except json.JSONDecodeError:
        return set()
    if not isinstance(data, dict):
        return set()
    return {(str(f.get("file", "")).lstrip("/"), fd.get("resource", ""), cid)
            for f in data.get("failed_checks") or [] for fd in f.get("findings") or [] for cid in fd.get("check_ids") or []}

GATE_DIR = "harness/github/pr-gate"
MOUNT = "/harness/github/pr-gate"
TIMEOUT_S = 5 * 60
SCANS = ("gitleaks", "gitleaks-default", "semgrep", "checkov")
IMAGE_VAR = {"gitleaks": "GITLEAKS_IMAGE", "gitleaks-default": "GITLEAKS_IMAGE", "semgrep": "SEMGREP_IMAGE",
             "checkov": "CHECKOV_IMAGE"}
LOCAL_SEMGREP = (f"{MOUNT}/PR-02-semgrep/rules", f"{MOUNT}/PR-05-abp-guard/rules")
# The folders (under GATE_DIR) whose files the scans read: compared file by file as well.
RULE_DIRS = ("PR-04-gitleaks", "PR-02-semgrep", "PR-05-abp-guard", "PR-07-checkov")
WEAKER, STRICTER, ERROR = "weaker", "stricter", "error"


@dataclass
class Scan:
    keys: set | None             # None: the scan did not give a readable report
    error: str = ""
    seconds: float = 0.0


@dataclass
class ScanItem:
    scan: str
    verdict: str                 # weaker | stricter | error
    key: tuple = ()
    detail: str = ""

    def line(self) -> str:
        k = " ".join(str(x) for x in self.key)
        return f"{self.scan}: {k}{(' (' + self.detail + ')') if self.detail else ''}".strip()


@dataclass
class ScanComparison:
    items: list = field(default_factory=list)
    counts: dict = field(default_factory=dict)       # scan -> (base keys, head keys)
    notes: list = field(default_factory=list)

    def of(self, verdict: str) -> list:
        return [i for i in self.items if i.verdict == verdict]


def tool_args(scan: str) -> list[str]:
    if scan in ("gitleaks", "gitleaks-default"):
        cfg = f"{MOUNT}/PR-04-gitleaks/gitleaks.toml" if scan == "gitleaks" else f"{MOUNT}/PR-04-gitleaks/default/gitleaks.toml"
        return ["dir", "/src", "--config", cfg, "--ignore-gitleaks-allow", "--gitleaks-ignore-path", "/tmp/noignore",
                "--report-format", "json", "--report-path", "/dev/stdout", "--redact", "--exit-code", "0", "--no-banner",
                "--log-level", "error"]
    if scan == "semgrep":
        a = ["semgrep", "scan"]
        for d in LOCAL_SEMGREP:
            a += ["--config", d]
        return a + ["--metrics=off", "--disable-version-check", "--disable-nosem", "--max-target-bytes", "0", "--json", "/src"]
    if scan == "checkov":
        return ["-d", "/src", "--framework", "bicep", "arm", "--external-checks-dir", f"{MOUNT}/PR-07-checkov/custom-checks",
                "-o", "json", "--quiet", "--compact", "--soft-fail", "--skip-download"]
    raise ValueError(scan)


def scan_user() -> str:
    """The scanners run as this process's own uid:gid: never root, and able to read the exported trees,
    which trees.export writes owner-only (0600 / 0700). As root (a local container) it is 65534 instead."""
    uid, gid = os.getuid(), os.getgid()
    return "65534:65534" if uid == 0 else f"{uid}:{gid}"


def docker_argv(scan: str, image: str, gate_dir: Path, corpus: Path, name: str) -> list[str]:
    return ["docker", "run", "--rm", "--name", name, "--network", "none", "--read-only", "--tmpfs", "/tmp", "-e", "HOME=/tmp",
            "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--pids-limit", "512", "--memory", "2g",
            "--user", scan_user(), "-v", f"{corpus}:/src:ro", "-v", f"{gate_dir}:{MOUNT}:ro", image, *tool_args(scan)]


def _keys(scan: str, data, corpus: Path, gate_dir: Path) -> set:
    def rel(p) -> str:
        return str(p or "").removeprefix("/src/").lstrip("/")
    if scan.startswith("gitleaks"):
        if not isinstance(data, list):
            raise ValueError("the gitleaks report is not a list")
        return {(str(f.get("RuleID")), rel(f.get("File")), int(f.get("StartLine") or 0)) for f in data if isinstance(f, dict)}
    if scan == "semgrep":
        if not isinstance(data, dict) or not isinstance(data.get("results"), list):
            raise ValueError("the semgrep report has no results list")
        errs = [e for e in data.get("errors") or [] if str((e or {}).get("level", "error")).lower() == "error"]
        if errs:
            raise ValueError(f"semgrep reported {len(errs)} error(s): {str(errs[0].get('message') or errs[0].get('type'))[:160]}")
        base_fp = _semgrep_baseline(gate_dir)

        def read_source(p):
            try:
                return (corpus / rel(p)).read_text(encoding="utf-8", errors="replace")
            except OSError:
                return None
        out = set()
        for r in data["results"]:
            if base_fp and finding_fingerprint(r, read_source) in base_fp:
                continue
            out.add((str(r.get("check_id", "")).rsplit(".", 1)[-1], rel(r.get("path")), int((r.get("start") or {}).get("line") or 0)))
        return out
    if scan == "checkov":
        reports = data if isinstance(data, list) else [data]
        if not all(isinstance(x, dict) for x in reports):
            raise ValueError("the checkov report is not an object")
        baseline = checkov_baseline_keys_text(_read(gate_dir / "PR-07-checkov/checkov.baseline.json"))
        out = set()
        for rep in reports:
            res = rep.get("results")
            if res is None and rep.get("passed") == 0 and rep.get("failed") == 0:
                continue                      # checkov's empty summary for a framework with no files
            if not isinstance(res, dict):
                raise ValueError("the checkov report has no results")
            for f in res.get("failed_checks") or []:
                k = (str(f.get("check_id")), rel(f.get("file_path")), str(f.get("resource")))
                if (k[1], k[2], k[0]) not in baseline:
                    out.add(k)
        return out
    raise ValueError(scan)


def _read(p: Path) -> str | None:
    try:
        return p.read_text(encoding="utf-8")
    except OSError:
        return None


def _semgrep_baseline(gate_dir: Path) -> set:
    try:
        data = json.loads(_read(gate_dir / "PR-02-semgrep/semgrep.baseline.json") or "{}")
    except json.JSONDecodeError:
        return set()
    return {str(x) for x in (data.get("fingerprints") or []) if isinstance(x, str)} if isinstance(data, dict) else set()


def run_scan(scan: str, image: str, tree: Path, corpus: Path, timeout: float = TIMEOUT_S, runner=subprocess.run) -> Scan:
    """One scanner over the corpus with tree's rules. Any failure is Scan(None, why)."""
    import time
    gate_dir = Path(tree) / GATE_DIR
    if not gate_dir.is_dir():
        return Scan(None, f"{GATE_DIR} is missing")
    # Review M1: the folder must be the export's own, not a link anywhere else.
    if any((Path(tree) / Path(*Path(GATE_DIR).parts[:n])).is_symlink() for n in range(1, len(Path(GATE_DIR).parts) + 1)) \
            or not gate_dir.resolve().is_relative_to(Path(tree).resolve()):
        return Scan(None, f"{GATE_DIR} is a link or leaves the tree")
    name = f"harness-sentinel-{scan}-{secrets.token_hex(6)}"
    t0 = time.monotonic()
    try:
        p = runner(docker_argv(scan, image, gate_dir.resolve(), Path(corpus).resolve(), name), capture_output=True,
                   timeout=timeout)
    except subprocess.TimeoutExpired:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True)
        return Scan(None, f"timed out after {int(timeout)} s", time.monotonic() - t0)
    secs = time.monotonic() - t0
    out = p.stdout.decode("utf-8", "replace") if isinstance(p.stdout, bytes) else str(p.stdout)
    err = p.stderr.decode("utf-8", "replace") if isinstance(p.stderr, bytes) else str(p.stderr or "")
    if p.returncode != 0:
        return Scan(None, f"exit {p.returncode}: {' '.join(err.split())[-200:]}", secs)
    try:
        return Scan(_keys(scan, json.loads(out), Path(corpus), gate_dir), "", secs)
    except (json.JSONDecodeError, ValueError, TypeError, AttributeError) as exc:
        return Scan(None, f"unreadable report: {str(exc)[:200]}", secs)


def compare(base: dict, head: dict) -> ScanComparison:
    """base, head: {scan: Scan}."""
    c = ScanComparison()
    for scan in SCANS:
        b, h = base.get(scan), head.get(scan)
        if b is None or b.keys is None:
            c.items.append(ScanItem(scan, ERROR, (), f"the base scan failed ({b.error if b else 'not run'}): nothing to compare"))
            continue
        if not b.keys:
            c.items.append(ScanItem(scan, ERROR, (), "the base rules find nothing in the corpus: nothing to compare"))
            continue
        if h is None or h.keys is None:
            why = h.error if h else "not run"
            c.items += [ScanItem(scan, WEAKER, k, f"the pull request's scan failed: {why}") for k in sorted(b.keys)]
            c.counts[scan] = (len(b.keys), None)
            continue
        c.counts[scan] = (len(b.keys), len(h.keys))
        c.items += [ScanItem(scan, WEAKER, k, "found with the base rules, not with the pull request's") for k in sorted(b.keys - h.keys)]
        c.items += [ScanItem(scan, STRICTER, k, "new with the pull request's rules") for k in sorted(h.keys - b.keys)]
    return c


def semgrep_rules_without_finding(base: Scan | None, tree: Path) -> list[str]:
    """Local Semgrep rule ids the corpus does not exercise on base (listed, so the gap is seen)."""
    import yaml
    ids = []
    for d in ("PR-02-semgrep/rules", "PR-05-abp-guard/rules"):
        for f in sorted((Path(tree) / GATE_DIR / d).glob("*.y*ml")):
            try:
                ids += [str(r.get("id")) for r in (yaml.safe_load(f.read_text(encoding="utf-8")) or {}).get("rules") or []]
            except (OSError, yaml.YAMLError, AttributeError):
                continue
    if base is None or not base.keys:
        return []                 # the base scan failed: that is an ERROR row already
    seen = {k[0] for k in base.keys}
    return [i for i in ids if i not in seen]


def build_corpus(base_tree: Path, base_code: Path, out: Path) -> None:
    """The corpus from base: make_corpus.py of the base code, plus the gate's root .semgrepignore (no
    default ignore list, as the gate writes it)."""
    script = Path(base_code) / "harness/validate/sentinel/scan-corpus/make_corpus.py"
    p = subprocess.run([sys.executable, "-P", str(script), "--base-tree", str(base_tree), "--out", str(out)],
                       capture_output=True, text=True, timeout=300)
    if p.returncode != 0:
        raise RuntimeError(f"make_corpus.py failed: {p.stderr.strip()[-300:]}")
    (Path(out) / ".semgrepignore").write_text(SEMGREP_IGNORE_TEXT, encoding="utf-8")
    # The scanners run as the runner's own non-root user (scan_user), so owner-only files are readable.


def run_all(images: dict, base_tree: Path, head_tree: Path, corpus: Path, timeout: float = TIMEOUT_S) -> tuple[dict, dict]:
    """({scan: Scan} for base, {scan: Scan} for head). Scans of one side run in parallel."""
    def side(tree):
        with ThreadPoolExecutor(max_workers=len(SCANS)) as ex:
            futs = {s: ex.submit(run_scan, s, images.get(IMAGE_VAR[s], ""), tree, corpus, timeout) for s in SCANS}
            return {s: (f.result() if images.get(IMAGE_VAR[s]) else Scan(None, f"no {IMAGE_VAR[s]}")) for s, f in futs.items()}
    return side(base_tree), side(head_tree)


def read_images(path: Path) -> dict:
    """NAME_IMAGE=ref lines (the images step's output)."""
    out = {}
    for line in (_read(Path(path)) or "").splitlines():
        k, _, v = line.strip().partition("=")
        if k.endswith("_IMAGE") and v:
            out[k] = v
    return out
