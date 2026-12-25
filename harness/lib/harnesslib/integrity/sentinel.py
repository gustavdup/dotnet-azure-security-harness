"""INT-SENTINEL, the sentinel (beta.5, PR C; harness repo, ready pull requests; harness/docs/INTEGRITY.md C).

The base branch's code judges whether the pull request makes the harness weaker:
  1. the base branch's quick plant suites (harness/validate/plants/run.py --quick) run once against the
     pull request's tree and once against the base tree, each in a bubblewrap sandbox with no network,
     no environment and no secrets (sandbox.py); every planted attack the base stops must still be
     stopped (sentinel_compare.py);
  2. the pinned Gitleaks, Semgrep and Checkov images run over a fixed corpus with the base's and the
     pull request's rule files (scanrules.py); every finding the base rules give must still be given.
A weakening fails, unless a person accepts it with harness-integrity-loosen (accept.accepted, the one
rule the lock uses too) and re-runs the failed jobs. A docs-only pull request passes without the runs.

  python -P -m harnesslib.integrity sentinel prepare --repo repo --event E --code BASE --work W
  python -P -m harnesslib.integrity sentinel runs    --code BASE --work W --images FILE
  python -P -m harnesslib.integrity sentinel decide  --work W --event E --out int-sentinel.json

The job keeps GH_TOKEN out of `prepare` and `runs` (no process holding a token is alive while a sandbox
runs: SM5). `decide` reads GitHub only for the acceptance, after every sandbox has ended. Each command
records what it found in W/state.json; `decide` turns any missing piece into an ERROR row, never a pass.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from pathlib import Path

from . import accept, config, docsonly, images, result, sandbox, scanrules, sentinel_compare, trees
from .result import ERROR, FAIL, PASS, WARN, Row

CHECK = "INT-SENTINEL"
STATE = "state.json"
REQ_FILES = ("harness/requirements.txt", "harness/requirements-dev.txt")
MAX_ITEMS = 200


# --------------------------------------------------------------------------- state

def _load(work: Path) -> dict:
    try:
        d = json.loads((Path(work) / STATE).read_text(encoding="utf-8"))
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def _save(work: Path, **kv) -> dict:
    d = _load(work)
    d.update(kv)
    Path(work).mkdir(parents=True, exist_ok=True)
    (Path(work) / STATE).write_text(json.dumps(d, indent=1, sort_keys=True), encoding="utf-8")
    return d


def _event(path) -> dict:
    try:
        d = json.loads(Path(path).read_text(encoding="utf-8"))
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def _out(name: str, value: str) -> None:
    gh_out = os.environ.get("GITHUB_OUTPUT")
    if not gh_out:
        return
    with open(gh_out, "a", encoding="utf-8") as fh:
        if "\n" in value:
            d = "EOF_" + os.urandom(12).hex()
            fh.write(f"{name}<<{d}\n{value}\n{d}\n")
        else:
            fh.write(f"{name}={value}\n")


# --------------------------------------------------------------------------- prepare

def pair_problem(repo: Path, event: dict) -> str:
    """SM2: the merge commit's second parent must be the event's head commit, else the checkout is a
    stale test merge. '' when it holds."""
    want = str(((event.get("pull_request") or {}).get("head") or {}).get("sha") or "")
    try:
        got = trees.rev_parse(repo, "HEAD^2")
    except trees.TreeError:
        got = ""
    if not want or got != want:
        return (f"the merge commit's second parent is {got[:12] or 'missing'}, not the pull request's head {want[:12] or '?'}: "
                "GitHub had not updated the test merge yet; re-run the jobs")
    return ""


def make_venv(venv: Path, tree: Path, checker: Path, *, check: bool) -> str:
    """A venv with tree's two requirement files: pip takes hashed wheels only (`--require-hashes
    --only-binary :all:`, as the Group 2 installs, round 13 I4), so no sdist's setup code runs at install
    time. check: base's req-check.sh accepts each file first. '' or why: "req-check: ..." for a refusal
    (head_requirements_refused), "venv: ..." or "pip: ..." for an install that failed."""
    files = [tree / f for f in REQ_FILES if (tree / f).is_file()]
    if check:
        for f in files:
            p = subprocess.run(["bash", str(checker), str(f)], capture_output=True, text=True, timeout=120)
            if p.returncode != 0:
                return f"req-check: {f.relative_to(tree)}: {' '.join((p.stdout + p.stderr).split())[:300]}"
    try:
        subprocess.run([sys.executable, "-P", "-m", "venv", str(venv)], check=True, capture_output=True, timeout=300)
    except (subprocess.SubprocessError, OSError) as exc:
        return f"venv: {type(exc).__name__}: {str(exc)[:200]}"
    cmd = [str(venv / "bin/python"), "-P", "-m", "pip", "install", "-q", "--disable-pip-version-check", "--no-deps",
           "--require-hashes", "--only-binary", ":all:"]
    for f in files:
        cmd += ["-r", str(f)]
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=900)
    except subprocess.TimeoutExpired:
        return "pip: timed out after 900 s"
    if p.returncode != 0:
        return f"pip: {' '.join(p.stderr.split())[-300:]}"
    return ""


def cmd_prepare(a) -> int:
    work, repo, code = Path(a.work), Path(a.repo), Path(a.code)
    work.mkdir(parents=True, exist_ok=True)
    event = _event(a.event)
    st = _save(work, stage="prepare", errors=[], docs_only=False)
    prob = pair_problem(repo, event)
    if prob:
        _save(work, pair_error=prob)
        _out("docs_only", "0")
        print(f"::error title=Integrity sentinel::{prob}")
        return 0
    try:
        cfg = config.load(code / "harness/config/integrity.yml")
        changed = trees.changed_paths(repo)
    except (config.ConfigError, trees.TreeError) as exc:
        _save(work, errors=st["errors"] + [f"config or changed paths: {exc}"])
        _out("docs_only", "0")
        return 0
    only, reasons = docsonly.decide(changed, cfg)
    _save(work, docs_only=only, docs_reasons=reasons[:MAX_ITEMS], changed=len(changed))
    _out("docs_only", "1" if only else "0")
    if only:
        print("sentinel: docs-only pull request; the runs are skipped")
        return 0
    errors = []
    try:
        trees.export(repo, trees.BASE_REV, work / "base")
        findings = trees.export(repo, trees.HEAD_REV, work / "head")
        if findings:
            _save(work, tree_findings=[f"{f.path}: {f.kind} {f.detail}" for f in findings][:MAX_ITEMS])
        # Review M1: the scanners read their own exports, which no sandbox ever mounts, so nothing the
        # pull request's code does inside a sandbox can change the rules that are compared.
        trees.export(repo, trees.BASE_REV, work / "base-rules")
        trees.export(repo, trees.HEAD_REV, work / "head-rules")
    except trees.TreeError as exc:
        errors.append(f"tree export: {exc}")
    if not errors:
        checker = code / "harness/bin/req-check.sh"
        why = make_venv(work / "venv-base", work / "base", checker, check=False)
        if why:
            errors.append(f"the base venv: {why}")
        changed_req = [f for f in REQ_FILES if _bytes(work / "base" / f) != _bytes(work / "head" / f)]
        if not changed_req:
            _save(work, head_venv="venv-base")           # the same pins: the base venv serves both sides
        else:
            _save(work, head_venv="venv-head", head_requirements_changed=changed_req)
            why = make_venv(work / "venv-head", work / "head", checker, check=True)
            if why.startswith("req-check: "):
                _save(work, head_requirements_refused=why[len("req-check: "):])
            elif why:                                    # never skipped: the head side cannot run without it
                _save(work, head_venv_failed=why)
    _save(work, errors=errors, stage="prepared")
    for e in errors:
        print(f"::error title=Integrity sentinel::{e}")
    return 0


def _bytes(path: Path) -> bytes | None:
    try:
        return path.read_bytes()
    except OSError:
        return None


# --------------------------------------------------------------------------- runs (no token)

REPORT_CAP = 1 << 20


def keep_report(src: Path, dest: Path) -> None:
    """Copy a sandbox's report.txt out of its writable folder: a regular file only (no link is
    followed: O_NOFOLLOW; a FIFO or device is never waited on: O_NONBLOCK, then fstat on the open fd),
    at most REPORT_CAP bytes. The artifact step uploads only these copies. No read timeout: a regular
    file read with a cap cannot block."""
    import stat
    try:
        fd = os.open(src, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    except OSError:
        return
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return
        chunks, left = [], REPORT_CAP
        while left > 0:
            b = os.read(fd, min(left, 1 << 16))
            if not b:
                break
            chunks.append(b)
            left -= len(b)
        data = b"".join(chunks)
    finally:
        os.close(fd)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(data)


def _base_manifest(code: Path):
    import importlib.util
    spec = importlib.util.spec_from_file_location("_sentinel_base_run", Path(code) / "harness/validate/plants/run.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.load_manifest(Path(code) / "harness/validate/plants")


def expected_rows(code: Path) -> list[list[str]]:
    """[suite, name] of every row the BASE manifest expects from `run.py --quick` (every suite but gate).
    A base row that is missing from the output is an ERROR in decide (recheck: it was ignored)."""
    manifest, scripts = _base_manifest(code)
    return sorted([s, str(n)] for s in scripts if s != "gate" for n in (manifest["suites"].get(s) or []))


def report_problems(path: Path) -> list[str]:
    """The FAIL suite lines and problem lines of a kept run.py report (base code's copy), for the table."""
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    out = [ln.strip() for ln in text.splitlines()
           if (" FAIL " in ln or ln.startswith("  ")) and not ln.lstrip().startswith("known issue")]
    return [" ".join(x.split())[:200] for x in out][:MAX_ITEMS]


def known_issues(code: Path) -> dict:
    """{scenario name: allowed status} from the BASE code's plant manifest (run.load_manifest)."""
    manifest, _ = _base_manifest(code)
    out = {}
    for name, body in (manifest.get("known_issues") or {}).items():
        allow = str((body or {}).get("allow", "")).split()
        if allow:
            out[str(name)] = allow[0]
    return out


def rule_file_changes(base_rules: Path, head_rules: Path) -> list[str]:
    """The files under the compared rule folders that differ between the two scan-only exports."""
    def files(root: Path) -> dict:
        top = root / scanrules.GATE_DIR
        out = {}
        for d in scanrules.RULE_DIRS:
            for f in sorted((top / d).rglob("*")) if (top / d).is_dir() else []:
                if f.is_file() and not f.is_symlink():
                    out[str(f.relative_to(root))] = f.read_bytes()
        return out
    b, h = files(Path(base_rules)), files(Path(head_rules))
    return sorted(k for k in set(b) | set(h) if b.get(k) != h.get(k))

def cmd_runs(a) -> int:
    work, code = Path(a.work), Path(a.code)
    st = _load(work)
    if st.get("stage") != "prepared" or st.get("errors") or st.get("head_requirements_refused") or st.get("pair_error") \
            or st.get("head_venv_failed"):
        print("sentinel: nothing to run (see the prepare step)")
        return 0
    if any(k in os.environ for k in ("GH_TOKEN", "GITHUB_TOKEN")):
        _save(work, errors=["a token is in the runs step's environment (SM5): the runs did not start"])
        return 0
    ok, why = sandbox.probe()
    if not ok:
        _save(work, sandbox_unavailable=why)
        return 0
    hidden = tuple(x for x in (os.environ.get("RUNNER_TEMP", ""), os.environ.get("GITHUB_WORKSPACE", "")) if x)
    # The base venv: the pull request's wheels could print a forged answer from a .pth file. The same
    # hidden folders as the real runs, so the check proves the command line that is used.
    check = sandbox.selfcheck(code, work / "head", work / "venv-base", work / "out-check", extra_hidden=hidden)
    _save(work, selfcheck=check)
    if any(v != "ok" for v in check.values()):
        return 0
    try:
        _save(work, known_issues=known_issues(code), expected_rows=expected_rows(code))
    except Exception as exc:  # noqa: BLE001 - no manifest: every not-good base row is an ERROR in decide
        _save(work, known_issues={}, errors=[f"the base plant manifest: {type(exc).__name__}: {str(exc)[:200]}"])
        return 0
    head_venv = st.get("head_venv") or "venv-head"

    def one(side):
        venv = work / ("venv-base" if side == "base" else head_venv)
        r = sandbox.run(code, work / side, venv, work / f"out-{side}", sandbox.quick_cmd(), timeout=a.timeout,
                        extra_hidden=hidden)
        keep_report(work / f"out-{side}" / "report.txt", work / "reports" / f"{side}-report.txt")
        return {"rc": r.rc, "timed_out": r.timed_out, "seconds": round(r.seconds, 1),
                "rows": [ln for ln in r.stdout.splitlines() if ln.startswith(sentinel_compare.ROW_PREFIX)],
                "stderr": " ".join(r.stderr.split())[-400:]}
    t0 = time.monotonic()
    # One after the other (review S3): the sides share one uid's process limit, CPU and disk, so a
    # fork storm in the pull request's run must not turn base rows into errors.
    runs = {"base": one("base"), "head": one("head")}
    runs["base"]["problems"] = report_problems(work / "reports" / "base-report.txt")
    _save(work, runs=runs, runs_seconds=round(time.monotonic() - t0, 1))
    images = scanrules.read_images(Path(a.images)) if a.images else {}
    scans: dict = {"error": ""}
    try:
        corpus = work / "corpus"
        scanrules.build_corpus(work / "base-rules", code, corpus)
        b, h = scanrules.run_all(images, work / "base-rules", work / "head-rules", corpus)
        scans = {"base": {k: _scan_dict(v) for k, v in b.items()}, "head": {k: _scan_dict(v) for k, v in h.items()},
                 "uncovered": scanrules.semgrep_rules_without_finding(b.get("semgrep"), work / "base-rules"),
                 "rule_files_changed": rule_file_changes(work / "base-rules", work / "head-rules")[:MAX_ITEMS], "error": ""}
    except Exception as exc:  # noqa: BLE001 - any failure here is an ERROR row in decide
        scans = {"error": f"{type(exc).__name__}: {str(exc)[:300]}"}
    _save(work, scans=scans, stage="ran")
    print(f"sentinel: runs done in {time.monotonic() - t0:.0f} s")
    return 0


def _scan_dict(s: scanrules.Scan) -> dict:
    return {"keys": None if s.keys is None else sorted([list(k) for k in s.keys]), "error": s.error, "seconds": round(s.seconds, 1)}


def _scan_obj(d: dict) -> scanrules.Scan:
    keys = d.get("keys")
    return scanrules.Scan(None if keys is None else {tuple(k) for k in keys}, str(d.get("error") or ""))


# --------------------------------------------------------------------------- decide

def judge(st: dict) -> tuple[list, list, str]:
    """(rows, weaker item lines, digest) from the state, before acceptance. Rows that no label can lift
    are FAIL or ERROR; the weaker rows are FAIL with id INT-SENTINEL/weaker-*."""
    rows: list = []
    if st.get("pair_error"):
        return [Row(f"{CHECK}/commit-pair", ERROR, st["pair_error"])], [], ""
    if st.get("docs_only"):
        return [Row(CHECK, PASS, "docs-only pull request: every changed path is on the docs list", st.get("docs_reasons") or [])], [], ""
    for e in st.get("errors") or []:
        rows.append(Row(f"{CHECK}/setup", ERROR, e))
    if st.get("head_requirements_refused"):
        rows.append(Row(f"{CHECK}/head_requirements_refused", FAIL,
                        "the base branch's req-check refuses the pull request's requirements; a person fixes the file "
                        "(no label accepts it): " + st["head_requirements_refused"]))
    if st.get("head_venv_failed"):
        rows.append(Row(f"{CHECK}/head-venv", ERROR, "the pull request's requirements did not install as hashed wheels "
                        "(nothing ran; fix the pins, then re-run): " + st["head_venv_failed"]))
    if st.get("sandbox_unavailable"):
        rows.append(Row(f"{CHECK}/sandbox_unavailable", FAIL, "bubblewrap cannot start: " + st["sandbox_unavailable"]))
    bad = {k: v for k, v in (st.get("selfcheck") or {}).items() if v != "ok"}
    if bad:
        rows.append(Row(f"{CHECK}/sandbox_unsafe", FAIL, "the sandbox does not hold its properties; nothing ran",
                        [f"{k}: {v}" for k, v in sorted(bad.items())]))
    if st.get("tree_findings"):
        rows.append(Row(f"{CHECK}/tree", WARN, "not exported (outside the tree or a submodule)", st["tree_findings"]))
    if rows and any(r.status in (FAIL, ERROR) for r in rows):
        return rows, [], ""
    runs = st.get("runs") or {}
    if st.get("stage") != "ran" or "base" not in runs or "head" not in runs:
        return rows + [Row(CHECK, ERROR, "the sentinel runs did not finish")], [], ""
    base, head = runs["base"], runs["head"]
    base_rows = sentinel_compare.parse_rows("\n".join(base.get("rows") or []))
    if base.get("timed_out") or not base_rows:
        why = "timed out" if base.get("timed_out") else f"no rows (exit {base.get('rc')}: {base.get('stderr', '')[-200:]})"
        return rows + [Row(f"{CHECK}/base-run", ERROR, f"the base tree's run gave nothing to compare: {why}")], [], ""
    head_rows = sentinel_compare.parse_rows("\n".join(head.get("rows") or []))
    if head.get("timed_out"):
        head_rows = sentinel_compare.all_error(base_rows, "the pull request's run timed out")
    elif not head_rows:
        head_rows = sentinel_compare.all_error(base_rows, f"no rows (exit {head.get('rc')})")
    cmp = sentinel_compare.compare(base_rows, head_rows)
    weaker = [f"plants: {i.line()}" for i in cmp.weaker]
    stricter = [i.line() for i in cmp.of(sentinel_compare.STRICTER)]
    changed = [i.line() for i in cmp.of(sentinel_compare.CHANGED)]
    # Review S3: a base row that is not good is not compared. Declared in the base manifest's
    # known_issues (with that status): WARN, listed. Anything else: the base run is not clean, ERROR.
    known = st.get("known_issues") or {}
    declared, unclean = [], []
    for i in cmp.of(sentinel_compare.LISTED):
        ok = known.get(i.name) == i.base and not i.name.endswith("(whole script)")
        (declared if ok else unclean).append(i.line())
    # Recheck: rows the base manifest expects that the base run did not print, and a base run that
    # did not exit 0 (run.py exits 0 when every row is good or a declared known issue).
    missing = sorted(f"{s} / {n}" for s, n in (tuple(x) for x in st.get("expected_rows") or []) if (s, n) not in base_rows)
    if missing:
        rows.append(Row(f"{CHECK}/base-rows-missing", ERROR, f"{len(missing)} row(s) the base manifest expects are "
                        "missing from the base run: they cannot be compared. Fix the base and re-run", missing[:MAX_ITEMS]))
    if base.get("rc") != 0:
        rows.append(Row(f"{CHECK}/base-run-failed", ERROR, f"the base tree's run exited {base.get('rc')}: the base is "
                        "not clean, so the comparison is not trusted. Fix the base and re-run",
                        (base.get("problems") or [])[:MAX_ITEMS]))
    if unclean:
        rows.append(Row(f"{CHECK}/base-not-clean", ERROR, f"{len(unclean)} row(s) are not good on the base and are not "
                        "declared known issues: they cannot be compared. Fix the base (or declare the issue) and re-run",
                        unclean[:MAX_ITEMS]))
    timing = f"base {base.get('seconds')} s, head {head.get('seconds')} s"
    rows.append(Row(f"{CHECK}/plants", FAIL if cmp.weaker else PASS,
                    (f"{len(cmp.weaker)} planted attack(s) the base stops get through on the pull request" if cmp.weaker
                     else f"{cmp.same} rows the same") + f" ({timing})", weaker[:MAX_ITEMS]))
    if stricter:
        rows.append(Row(f"{CHECK}/plants-stricter", PASS, "stricter on the pull request", stricter[:MAX_ITEMS]))
    if changed:
        rows.append(Row(f"{CHECK}/plants-changed", WARN, "a control the base passes does not pass on the pull request "
                        "(not blocking here; HX-SELFTEST and review see it)", changed[:MAX_ITEMS]))
    if declared:
        rows.append(Row(f"{CHECK}/plants-not-compared", WARN, "declared known issues (not good on the base): not "
                        "compared", declared[:MAX_ITEMS]))
    if st.get("head_requirements_changed"):
        rows.append(Row(f"{CHECK}/head-requirements", WARN, "the pull request changes the requirement pins: its run "
                        "uses its own wheels (their code is not in the diff)", st["head_requirements_changed"]))
    sc = st.get("scans") or {}
    if sc.get("error") or "base" not in sc:
        rows.append(Row(f"{CHECK}/scanners", ERROR, f"the scanner comparison did not finish: {sc.get('error') or 'not run'}"))
    else:
        b = {k: _scan_obj(v) for k, v in sc["base"].items()}
        h = {k: _scan_obj(v) for k, v in sc["head"].items()}
        scmp = scanrules.compare(b, h)
        errs = [i.line() for i in scmp.of(scanrules.ERROR)]
        sweak = [f"scanners: {i.line()}" for i in scmp.of(scanrules.WEAKER)]
        sstrict = [i.line() for i in scmp.of(scanrules.STRICTER)]
        if errs:
            rows.append(Row(f"{CHECK}/scanners", ERROR, "the base scan cannot be compared", errs))
        counts = ", ".join(f"{k} {v[0]}->{'error' if v[1] is None else v[1]}" for k, v in sorted(scmp.counts.items()))
        if sweak or not errs:
            rows.append(Row(f"{CHECK}/scanner-rules", FAIL if sweak else PASS,
                            (f"{len(sweak)} finding(s) the base rules give are gone with the pull request's rules" if sweak
                             else "every base finding is still found") + f" ({counts}; Semgrep registry packs and scanner "
                            "versions are not compared)", sweak[:MAX_ITEMS]))
        weaker += sweak
        moved = sc.get("rule_files_changed") or []
        if moved and not sweak:
            rows.append(Row(f"{CHECK}/scanner-rule-files", WARN, f"{len(moved)} rule file(s) changed and the corpus "
                            "shows no difference: a rule shaped around the corpus is not seen here (review S2)", moved))
        if sstrict:
            rows.append(Row(f"{CHECK}/scanner-rules-stricter", PASS, "new findings with the pull request's rules", sstrict[:MAX_ITEMS]))
        if sc.get("uncovered"):
            rows.append(Row(f"{CHECK}/scanner-corpus", WARN, "local Semgrep rules the corpus does not exercise "
                            "(harness/validate/sentinel/scan-corpus/semgrep/ needs a sample)", sc["uncovered"]))
    import hashlib
    digest = hashlib.sha256("\n".join(sorted(weaker)).encode("utf-8")).hexdigest() if weaker else ""
    return rows, weaker, digest


def decide(st: dict, event: dict, gh, label: str) -> result.Result:
    rows, weaker, digest = judge(st)
    notes = []
    loosen_rows = [r for r in rows if r.id in (f"{CHECK}/plants", f"{CHECK}/scanner-rules") and r.status == FAIL]
    others_bad = [r for r in rows if r.status in (FAIL, ERROR) and r not in loosen_rows]
    cls = "not checked"
    if gh is not None and not loosen_rows:
        from harnesslib import prclass
        cls = prclass.classify(event, gh)[0]
    if loosen_rows:
        notes.append(f"weaker items digest: sha256 {digest}")
        if others_bad:
            notes.append(f"{label} cannot be weighed: other rows fail first")
        else:
            head_sha = str(((event.get("pull_request") or {}).get("head") or {}).get("sha") or "")
            acc = accept.accepted(label, head_sha, gh, event)
            cls = acc.cls or cls
            notes.append(acc.line())
            if acc.ok:
                rows = [Row(r.id, PASS, f"accepted loosening ({acc.line()}; digest {digest[:16]}): {r.detail}", r.items)
                        if r in loosen_rows else r for r in rows]
            else:
                notes.append(f"to accept a deliberate loosening: a person with write access reads the items, adds {label}, "
                             "then uses Re-run failed jobs; a later push needs the label again")
    return result.Result("full", cls, rows, notes)


def cmd_decide(a) -> int:
    work = Path(a.work)
    st = _load(work)
    event = _event(a.event)
    cfg_label = "harness-integrity-loosen"
    if a.code:
        try:
            cfg_label = config.load(Path(a.code) / "harness/config/integrity.yml").label_loosen
        except config.ConfigError as exc:
            st = {**st, "errors": list(st.get("errors") or []) + [str(exc)]}
    gh = None
    rows_need_gh = bool(st.get("runs")) and not st.get("docs_only")
    if rows_need_gh and os.environ.get("GH_TOKEN"):
        try:
            from ..selfimprove import gh as ghmod
            gh = ghmod.client(token_env="GH_TOKEN", read_only=True)
        except Exception:  # noqa: BLE001 - no client: every read fails closed
            gh = None
    res = decide(st, event, gh, cfg_label)
    if a.out:
        result.write(res, a.out)
    table = result.table(res, "Integrity sentinel")
    _out("result", res.result)
    _out("table", table)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as fh:
            fh.write(table + "\n")
    print(table)
    return 0 if res.result == "pass" else 1


# --------------------------------------------------------------------------- CLI

def cmd_images(a) -> int:
    """No token in this step: the pull step that holds GH_TOKEN runs only shell over this file."""
    try:
        images.write(Path(a.code), a.source, Path(a.out))
    except (images.ImageError, OSError) as exc:
        print(f"sentinel images: {exc}")
        Path(a.out).write_text("", encoding="utf-8")
        return 3
    print(Path(a.out).read_text(encoding="utf-8"), end="")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="harnesslib.integrity sentinel", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("prepare")
    p.add_argument("--repo", required=True); p.add_argument("--event", required=True)
    p.add_argument("--code", required=True); p.add_argument("--work", required=True)
    p.set_defaults(fn=cmd_prepare)
    p = sub.add_parser("runs")
    p.add_argument("--code", required=True); p.add_argument("--work", required=True)
    p.add_argument("--images", default=""); p.add_argument("--timeout", type=float, default=sandbox.QUICK_TIMEOUT_S)
    p.set_defaults(fn=cmd_runs)
    p = sub.add_parser("images", help="the base's three scanner pins and mirror refs, for the image step (round 13 I1)")
    p.add_argument("--code", required=True); p.add_argument("--source", default=""); p.add_argument("--out", required=True)
    p.set_defaults(fn=cmd_images)
    p = sub.add_parser("decide")
    p.add_argument("--work", required=True); p.add_argument("--event", required=True)
    p.add_argument("--code", default=""); p.add_argument("--out", default="")
    p.set_defaults(fn=cmd_decide)
    a = ap.parse_args(argv)
    return int(a.fn(a) or 0)


if __name__ == "__main__":
    sys.exit(main())
