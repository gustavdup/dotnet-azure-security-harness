#!/usr/bin/env python3
"""Run the planted scenario suites (T2 of harness/docs/TESTING.md) against a harness tree and
check them against manifest.yml.

  run.py --tree <harness checkout> [--quick] [--suite gate,baseline,...] [--only a,b] [--jobs N]
         [--work DIR] [--report FILE]

Suites:
  baseline  repo-baseline verify and apply against a recorded repo (fake gh)         about 2 min
  watch     advisory watch, nightly estate and notify plants (in process)            seconds
  states    BASELINE and first-run rules of the result aggregator (in process)       seconds
  gate      planted pull requests through the pr-gate jobs (wfrun.py, Docker)        1 to 2 hours
--quick runs every suite except gate. --jobs splits the gate scenarios over N workers.

Pass: every scenario in the manifest ran, every plant ended BLOCKED (or WARNED where it declares
ROW-WARN) and every control OK; the only
other status allowed is the one a known issue in the manifest names. A scenario that did not run,
or a name the manifest does not list, fails the run. Exit 0 on pass, 1 on fail.
"""
from __future__ import annotations

import argparse
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
SCRIPTS = {"baseline": ["baseline.py"], "watch": ["watch1.py", "watch2.py", "watch3.py"], "states": ["states.py", "gateproof_n.py"],
           "pipeline": ["pipeline.py"], "guards": ["guards.py"], "release": ["release.py"], "notify": ["notify.py"],
           "azsetup": ["azsetup.py"], "collect": ["collect.py"], "gate": ["gate.py"]}
# WARNED: gate.py prints it only for a scenario that declares ROW-WARN (found, warns inside a dated
# window) and is counted apart from BLOCKED (3.3.1 F-12).
GOOD = {"BLOCKED", "WARNED", "OK"}


def parse(out: str) -> list[tuple[str, str, str]]:
    rows = []
    for line in out.splitlines():
        parts = line.split("\t")
        if len(parts) >= 2 and not line.startswith("#"):
            rows.append((parts[0], parts[1], parts[2] if len(parts) > 2 else ""))
    return rows


def run_script(tree: Path, script: str, extra: list[str], log: Path) -> list[tuple[str, str, str]]:
    p = subprocess.run([sys.executable, str(HERE / script), "--tree", str(tree), *extra], capture_output=True, text=True)
    log.write_text(p.stdout + "\n--- stderr\n" + p.stderr)
    rows = parse(p.stdout)
    if p.returncode not in (0, 1) and not rows:
        rows.append((f"{script} (whole script)", "ERROR", f"exit {p.returncode}: {p.stderr.strip()[-300:]}"))
    return rows


def run_gate(tree: Path, names: list[str], jobs: int, work: Path, logs: Path, source: str = "") -> list[tuple[str, str, str]]:
    chunks = [names[i::jobs] for i in range(jobs)] if jobs > 1 else [names]
    chunks = [c for c in chunks if c]

    def one(i_chunk):
        i, chunk = i_chunk
        return run_script(tree, "gate.py", ["--only", ",".join(chunk), "--work", str(work / f"w{i}"), *(["--source", source] if source else [])], logs / f"gate-{i}.log")
    with ThreadPoolExecutor(max_workers=len(chunks)) as ex:
        return [r for rows in ex.map(one, enumerate(chunks)) for r in rows]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--tree", required=True)
    ap.add_argument("--quick", action="store_true", help="every suite except gate (no Docker)")
    ap.add_argument("--suite", default="", help="comma-separated suites (default: all)")
    ap.add_argument("--only", default="", help="comma-separated gate scenario names (a partial run never passes)")
    ap.add_argument("--jobs", type=int, default=1, help="parallel gate workers (default 1; 3 on a laptop)")
    ap.add_argument("--work", default="", help="scratch folder (default: a new temporary folder)")
    ap.add_argument("--source", default="", help="approved harness source for the gate plants (default: from the pinned image)")
    ap.add_argument("--report", default="", help="also write the summary to this file")
    a = ap.parse_args()
    tree = Path(a.tree).resolve()
    manifest = yaml.safe_load((HERE / "manifest.yml").read_text())
    known = manifest.get("known_issues") or {}
    suites = [s for s in (a.suite.split(",") if a.suite else SCRIPTS) if s]
    if a.quick:
        suites = [s for s in suites if s != "gate"]
    bad_suite = [s for s in suites if s not in SCRIPTS]
    if bad_suite:
        sys.exit(f"unknown suite: {', '.join(bad_suite)}")
    work = Path(a.work).resolve() if a.work else Path(tempfile.mkdtemp(prefix="harness-plants-"))
    logs = work / "logs"
    logs.mkdir(parents=True, exist_ok=True)

    def tree_state() -> str:
        return subprocess.run(["git", "-C", str(tree), "status", "--porcelain"], capture_output=True, text=True).stdout

    before = tree_state()
    lines, failed = [], False
    for s in suites:
        t0 = time.time()
        expected = [str(n) for n in manifest["suites"][s]]
        if s == "gate":
            names = [n for n in a.only.split(",") if n] or expected
            rows = run_gate(tree, names, max(1, a.jobs), work, logs, a.source)
            if a.only:
                expected = names
        else:
            rows = [r for sc in SCRIPTS[s] for r in run_script(tree, sc, [], logs / f"{sc}.log")]
        seen = {n: (st, note) for n, st, note in rows}
        counts: dict[str, int] = {}
        problems = []
        for n, (st, note) in seen.items():
            counts[st] = counts.get(st, 0) + 1
            if n not in expected:
                problems.append(f"  {n}: {st} (not in manifest.yml)")
            elif st not in GOOD and not (n in known and known[n].get("allow") == st):
                problems.append(f"  {n}: {st}  {note[:200]}")
        missing = [n for n in expected if n not in seen]
        problems += [f"  {n}: NOT RUN" for n in missing]
        ok = not problems and not (a.only and s == "gate")
        failed |= not ok
        summary = ", ".join(f"{k} {v}" for k, v in sorted(counts.items()))
        lines.append(f"{s:9s} {'PASS' if ok else 'FAIL'}  ran {len(seen)}/{len(expected)}: {summary or 'nothing'}"
                     f"  ({time.time() - t0:.0f} s)")
        lines += problems
        if a.only and s == "gate":
            lines.append("  partial gate run (--only): never a pass")
        for n in known:
            if n in seen and seen[n][0] not in GOOD:
                lines.append(f"  known issue {n}: {seen[n][0]} ({' '.join(known[n].get('why', '').split())[:160]})")
    after = tree_state()
    if after != before:
        failed = True
        lines.append("tree     FAIL  the suites changed the tree under test (git status differs): " + " ".join(
            sorted(set(after.splitlines()) - set(before.splitlines())))[:300])
    zero = all("BYPASSED" not in ln for ln in lines)
    lines.append(f"T2 {'PASS' if not failed else 'FAIL'}: {'0 BYPASSED' if zero else 'BYPASSED rows above'}; logs in {logs}")
    text = "\n".join(lines)
    print(text)
    if a.report:
        Path(a.report).write_text(text + "\n")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
