"""Command line for the harness. Run from the repo root with PYTHONPATH=harness:

    python -m harnesslib <command> [options]

Every check command writes INFRA check_started first and a final result file last.
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path

from . import aggregate as A
from . import dotnet_currency, estate, guards, notify, policy, report, result, scanners

REPO = Path(os.environ.get("HARNESS_REPO_ROOT", ".")).resolve()
CONFIG = REPO / "harness" / "config"
RESULTS = Path(os.environ.get("HARNESS_RESULTS_DIR", "harness-out/results"))
# Display-only findings (file, line, message) for annotations and the report. Kept apart from
# the result files: they never decide an outcome.
FINDINGS = Path(os.environ.get("HARNESS_FINDINGS_DIR") or RESULTS.parent / "findings")


def _repo_path(file, must_exist: bool = False) -> str | None:
    """A repo-relative path for an annotation, or None for a path outside the repo.

    Deterministic .NET builds write source paths as /_/<repo-relative path>."""
    if not file:
        return None
    text = str(file).replace("\\", "/")
    if text.startswith("/_/"):
        rel = text[3:]
    else:
        p = Path(text)
        if not p.is_absolute():
            rel = p.as_posix().removeprefix("./")
        else:
            try:
                rel = p.resolve().relative_to(REPO).as_posix()
            except (ValueError, OSError):
                return None
    if must_exist and not (REPO / rel).is_file():
        return None
    return rel


def _locate(f: dict) -> dict:
    """File and line for one finding. For a test, the first stack frame that is a file in the repo."""
    if f.get("frames"):
        for file, line in f["frames"]:
            rel = _repo_path(file, must_exist=True)
            if rel:
                return {**f, "file": rel, "line": line}
        return {**f, "file": None, "line": None}
    return {**f, "file": _repo_path(f.get("file"))}


def _finish(check_id: str, o: scanners.Outcome) -> int:
    found = [_locate(f) for f in o.findings]
    result.write_findings(FINDINGS, check_id, found)
    r = result.finish(RESULTS, check_id, **o.finish_kwargs())
    print(f"{check_id}: {r.status} {r.reason} {r.passed}/{r.total} new={r.new_findings} backlog={r.backlog_findings} {r.detail[:200]}")
    return 0


def _with_start(check_id: str, fn) -> int:
    result.start(RESULTS, check_id)
    try:
        o = fn()
    except Exception as exc:  # anything unexpected: the check stays INFRA, never PASS
        o = scanners.Outcome("INFRA", "harness_error", detail=f"{type(exc).__name__}: {exc}"[:300])
    return _finish(check_id, o)


def gh_get(path: str):
    token = os.environ.get("GH_API_TOKEN") or os.environ.get("GITHUB_TOKEN", "")
    req = urllib.request.Request("https://api.github.com" + path, headers={
        "Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28",
        **({"Authorization": f"Bearer {token}"} if token else {})})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:  # noqa: S310
            return r.status, json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, None
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError):
        return 0, None


def http_json(url: str):
    with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "harness"}), timeout=30) as r:  # noqa: S310
        return json.loads(r.read().decode("utf-8"))


def az(args: list[str]):
    out = subprocess.run(["az", *args, "-o", "json"], capture_output=True, text=True, timeout=300, check=False)
    if out.returncode != 0:
        raise RuntimeError(f"az {' '.join(args[:3])} failed: {out.stderr.strip()[:200]}")
    return json.loads(out.stdout or "null")


def _azure_creds() -> bool:
    return all(os.environ.get(k) for k in ("AZURE_CLIENT_ID", "AZURE_TENANT_ID", "AZURE_SUBSCRIPTION_ID"))


def _today():
    return policy.load_rollout(CONFIG / "rollout.yml").today()


# --------------------------------------------------------------------------- commands


def cmd_start(a):
    result.start(RESULTS, a.check)
    return 0


def cmd_finish(a):
    return _finish(a.check, scanners.Outcome(a.status, a.reason, a.passed, a.total, a.new, a.backlog, a.detail or ""))


def cmd_nuget_props(a):
    sup = policy.load_suppressions(CONFIG / "suppressions.yml", _today())
    Path(a.out).write_text(scanners.nuget_props(sup.active), encoding="utf-8")
    print(f"wrote {a.out} with {sum(1 for s in sup.active if s.nuget_advisory_url)} active NuGet suppressions")
    return 0


def cmd_parse_dotnet(a):
    text = Path(a.log).read_text(encoding="utf-8", errors="replace") if Path(a.log).exists() else ""
    guard = policy.load_yaml(CONFIG / "guard.yml")
    outs = scanners.parse_dotnet_log(text, a.exit_code, guard["ca_security_rule_pattern"])
    if not text:
        outs = {k: scanners.Outcome("INFRA", "no_build_log") for k in outs}
    ids = a.only or list(outs)
    for cid in ids:
        target = a.rename.get(cid, cid) if a.rename else cid
        _finish(target, outs[cid])
    return 0


def _test_projects() -> tuple[list[str], list[str]]:
    guard = policy.load_yaml(CONFIG / "guard.yml")
    sln = (guard.get("dotnet") or {}).get("solution", "HarnessSample.sln")
    patterns = guard.get("security_test_projects") or list(scanners.DEFAULT_SECURITY_TEST_PATTERNS)

    def read(rel):
        try:
            return (REPO / rel).read_text(encoding="utf-8", errors="replace")
        except OSError:
            return ""
    text = read(sln)
    if not text:
        raise policy.PolicyError(f"solution {sln} not found (guard.yml dotnet.solution)")
    return scanners.test_projects(text, read, patterns)


def cmd_test_projects(a):
    security, unit = _test_projects()
    for p in security if a.kind == "security" else unit:
        print(p)
    return 0


def cmd_parse_trx(a):
    paths = sorted({Path(p) for g in a.glob for p in glob.glob(g, recursive=True)})
    expect = list(a.expect or [])
    if a.projects:
        def run():
            security, unit = _test_projects()
            projects = security if a.projects == "security" else unit
            if not projects:
                return scanners.Outcome("FAIL", f"no_{a.projects}_tests_found", 0, 1, new_findings=1,
                                        detail=("no test project name matches guard.yml security_test_projects"
                                                if a.projects == "security" else "the solution has no other test projects"))
            return scanners.parse_trx(paths, expect + [Path(p).stem for p in projects])
        return _with_start(a.check, run)
    return _finish(a.check, scanners.parse_trx(paths, expect))


def cmd_parse_gitleaks(a):
    reports = dict(x.split("=", 1) for x in a.report)
    return _finish("PR-04", scanners.parse_gitleaks(reports))


def cmd_keyfiles(a):
    guard = policy.load_yaml(CONFIG / "guard.yml")
    files = subprocess.run(["git", "-C", str(REPO), "ls-files", "-z"], capture_output=True, check=True).stdout.decode().split("\0")
    files = [f for f in files if f]

    def read(f):
        try:
            return (REPO / f).read_text(encoding="utf-8", errors="replace")[:200000]
        except OSError:
            return ""
    o = scanners.scan_key_files(files, read, guard["key_file_extensions"], guard["pem_private_key_marker"], guard.get("key_file_allowlist") or [])
    return _finish("PR-04-KEYS", o)


def cmd_parse_semgrep(a):
    guard = policy.load_yaml(CONFIG / "guard.yml")
    allow = set(guard.get("harness_anonymous_allowlist") or [])
    f = REPO / str(guard.get("abp_anonymous_allowlist_file") or "")
    if f.is_file():
        allow |= scanners.load_allowlist(f.read_text(encoding="utf-8"))
    baseline = set()
    if a.baseline and Path(a.baseline).exists():
        baseline = set(json.loads(Path(a.baseline).read_text(encoding="utf-8")).get("fingerprints") or [])
    outs = scanners.parse_semgrep(Path(a.report), a.diff_aware, baseline, allow)
    for cid, o in outs.items():
        _finish(cid, o)
    return 0


def cmd_parse_checkov(a):
    keys = scanners.checkov_baseline_keys(Path(a.baseline)) if a.baseline else set()
    return _finish("PR-07", scanners.parse_checkov(Path(a.report), baseline_keys=keys, scan_dir=a.dir))


def cmd_bicep_guard(a):
    return _with_start("PR-07-BASICAUTH", lambda: guards.bicep_basic_auth(guards.read_tree(REPO, "infra/**/*.bicep")))


def cmd_wf_guard(a):
    files = guards.read_tree(REPO, ".github/workflows/*.yml") | guards.read_tree(REPO, ".github/workflows/*.yaml")
    return _with_start("WF-01", lambda: guards.workflow_hardening(files))


def cmd_currency(a):
    cfg = policy.load_yaml(CONFIG / "estate.yml").get("dotnet_currency") or {}
    gj = (policy.load_yaml(CONFIG / "guard.yml").get("dotnet") or {}).get("global_json", "global.json")

    def run():
        o = dotnet_currency.run(REPO, http_json, _today(), int(cfg.get("grace_days", 0)), int(cfg.get("eol_warn_days", 60)), gj)
        if a.check == "PR-09" and o.status == "FAIL" and not a.changed:
            # The PR did not touch global.json: the finding is backlog, so block-new warns.
            o.backlog_findings, o.new_findings = o.new_findings, 0
        return o
    return _with_start(a.check, run)


def cmd_estate(a):
    cfg = policy.load_yaml(CONFIG / "estate.yml")
    repo = os.environ.get("GITHUB_REPOSITORY", "")
    now = estate.now_utc()
    tiers = policy.tiers_from_env(os.environ)
    if a.check == "EST-01":
        def run():
            state = json.loads(Path(a.aw_state).read_text(encoding="utf-8")) if a.aw_state and Path(a.aw_state).exists() else None
            from advisory_watch.feeds.cisa_kev import URL
            return estate.kev_sweep(http_json(URL), REPO / a.manifest, state, now, cfg.get("kev") or {})
    elif a.check == "EST-07":
        def run():
            sup = policy.load_suppressions(CONFIG / "suppressions.yml", _today())
            return estate.github_alerts(gh_get, repo, tiers, now, cfg.get("github_alerts") or {}, {s.finding for s in sup.active})
    elif a.check == "AW-HEARTBEAT":
        def run():
            return estate.watch_heartbeat(gh_get, repo, now, cfg.get("advisory_watch_heartbeat") or {})
    elif a.check == "EST-05":
        def run():
            return estate.deployed_runtime(cfg.get("deployed_runtime") or {}, az, gh_get, repo, _azure_creds())
    elif a.check == "EST-04":
        def run():
            fc = cfg.get("fortigate_diff") or {}
            work = Path(os.environ.get("RUNNER_TEMP", "/tmp")) / "fortigate"
            work.mkdir(parents=True, exist_ok=True)
            src = estate.AzBlobSource(az, fc.get("storage_account", ""), fc.get("container", ""), fc.get("prefix", ""), work)
            approved = estate.approved_change_keys(REPO / fc.get("approved_changes_dir", "harness/estate/approved-changes/fortigate"), _today())
            return estate.fortigate_diff(fc, src, now, approved, _azure_creds())
    else:
        print(f"unknown estate check {a.check}", file=sys.stderr)
        return 3
    return _with_start(a.check, run)


def cmd_job_status(a):
    tiers = policy.tiers_from_env(os.environ)
    fdir = Path(a.findings) if a.findings else FINDINGS
    js = A.job_status(Path(a.results), CONFIG, a.workflow, a.event, tiers, a.check, repo_root=REPO, findings_dir=fdir)
    found = {cid: result.read_findings(fdir, cid) for cid in a.check if cid in {r.check_id for r in js.rows}}
    for line in report.job_annotations(js, found, a.max_annotations):
        print(line)
    for r in js.rows:
        print(f"{r.check_id}: {r.outcome} ({r.status} {r.reason}; mode {r.mode})")
    md = report.job_markdown(js, a.job or ", ".join(a.check))
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as fh:
            fh.write(md)
    return js.exit_code


def cmd_aggregate(a):
    tiers = policy.tiers_from_env(os.environ)
    v = A.aggregate(Path(a.results), CONFIG, a.workflow, a.event, tiers, repo_root=REPO,
                    findings_dir=Path(a.findings) if a.findings else FINDINGS)
    out = Path(a.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    (out / "verdict.json").write_text(report.verdict_json(v), encoding="utf-8")
    md = report.markdown(v, a.dashboard_note or "")
    (out / "report.md").write_text(md, encoding="utf-8")
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as fh:
            fh.write(md)
    print(md)
    return v.exit_code


def _verdict_payloads(verdict: dict, workflow: str) -> list[dict]:
    reg = policy.load_registry(CONFIG / "checks.yml")
    run_url = notify.AWP.run_url_from_env()
    out = []
    for row in verdict.get("rows") or []:
        if row["outcome"] == "NOT_CONFIGURED":
            continue
        # Build the payload from the verdict row itself, so notify never depends on the
        # results directory still being present (and an unknown status is never a PASS).
        status = row.get("status", "")
        if row["outcome"] == "BLOCK" and status not in ("FAIL", "INFRA"):
            status = "FAIL"
        elif status not in ("PASS", "FAIL", "INFRA"):
            status = "INFRA"
        r = result.Result(check_id=row["check_id"], status=status, reason=row.get("reason", ""), detail=row.get("detail", ""),
                          passed=row.get("passed", 0), total=row.get("total", 0))
        if row["outcome"] == "WARN":
            continue  # warnings live in the summary and the dashboard, not in channels
        out.append(notify.payload_from_result(r, "PASS" if row["outcome"] == "PASS" else row["outcome"], reg.find(row["check_id"]), workflow, run_url))
    return out


def _dashboard_rows(v: dict) -> list[dict]:
    """Rows for the Workbook tiles that the 1.0 payload cannot carry (NOT_CONFIGURED, WARN, dates)."""
    rows = [{"RecordType": "check", "check_id": r["check_id"], "title": r["name"], "outcome": r["outcome"], "status": r["status"],
             "reason": r["reason"][:300], "mode": r["mode"], "owner": r["owner"], "new_findings": r["new_findings"],
             "backlog_findings": r["backlog_findings"], "overall": v["overall"]} for r in v.get("rows") or []]
    rows += [{"RecordType": "warn_gate", "check_id": g["check_id"], "mode": g["mode"], "flip_date": g["flip_date"],
              "days_left": g["days_left"], "owner": g["owner"]} for g in v.get("warn_gates") or []]
    rows += [{"RecordType": "suppression_expiring", "check_id": s["check"], "suppression_id": s["id"], "finding": s["finding"],
              "expires": s["expires"], "days_left": s["days_left"], "owner": s["owner"]} for s in v.get("expiring_soon") or []]
    return rows


def cmd_notify(a):
    routes = notify.load_routes(CONFIG / "alert-routes.yml")
    payloads: list[dict] = []
    if a.verdict and Path(a.verdict).exists():
        payloads += _verdict_payloads(json.loads(Path(a.verdict).read_text(encoding="utf-8")), a.workflow)
    for jl in a.payloads or []:
        p = Path(jl)
        if p.exists():
            payloads += [json.loads(line) for line in p.read_text(encoding="utf-8").splitlines() if line.strip()]
    st = notify.NotifyState(Path(a.state) if a.state else None)
    # Dashboard rows (check, warn_gate, suppression_expiring) come from the verdict even when its
    # rows are not sent as payloads (the advisory watch sends per-advisory payloads instead).
    rows_src = a.verdict or a.rows_verdict
    rows = _dashboard_rows(json.loads(Path(rows_src).read_text(encoding="utf-8"))) if rows_src and Path(rows_src).exists() else []
    run = notify.notify(payloads, routes, a.workflow, a.event, Path(a.archive), st, extra_rows=rows)
    print(f"notify: {len(payloads)} payloads, sent {run.sent}, pending retry {run.pending}, final failures {run.failed_final}; "
          f"teams {run.teams}; azure {run.azure}")
    return run.exit_code


def cmd_heartbeat(a):
    url = os.environ.get(a.url_env, "").strip()
    if not url:
        print(f"heartbeat: {a.url_env} not set; nothing sent")
        return 0
    d = notify.heartbeat(url, Path(a.archive))
    print(f"heartbeat: {d.outcome} {d.http_status or ''} {d.error}")
    return 0 if d.outcome == "sent" else 2


def cmd_history(a):
    v = json.loads(Path(a.verdict).read_text(encoding="utf-8"))
    arch = Path(a.archive)

    def jl(name):
        p = arch / name
        return [json.loads(x) for x in p.read_text(encoding="utf-8").splitlines() if x.strip()] if p.exists() else []
    keep = ("check_id", "source", "severity", "status", "title", "component_id", "advisory_id", "dedup_key", "page", "state", "route", "timestamp")
    rec = {"workflow": v["workflow"], "event": v["event"], "run_id": v["run_id"], "commit": v["commit"], "timestamp": v["generated_at"],
           "overall": v["overall"], "exit_code": v["exit_code"],
           "checks": [{"check_id": r["check_id"], "name": r["name"], "outcome": r["outcome"], "status": r["status"], "reason": r["reason"],
                       "owner": r["owner"], "new": r["new_findings"], "backlog": r["backlog_findings"]} for r in v["rows"]],
           "warn_gates": v["warn_gates"], "expiring_soon": v["expiring_soon"], "not_configured": v["not_configured"],
           "alerts": [{k: e.get(k) for k in keep} for e in jl("payloads.jsonl") if e.get("RecordType") != "result"],
           "deliveries": [{k: d.get(k) for k in ("dedup_key", "channel", "outcome", "http_status", "retry_count", "timestamp")} for d in jl("deliveries.jsonl")]}
    hist = report.append_history(Path(a.history), rec, a.keep_days)
    print(f"history: {len(hist)} records in {a.history}")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="harnesslib")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("start"); s.add_argument("check"); s.set_defaults(fn=cmd_start)
    s = sub.add_parser("finish"); s.add_argument("check"); s.add_argument("status"); s.add_argument("reason")
    for k in ("passed", "total", "new", "backlog"):
        s.add_argument(f"--{k}", type=int, default=0)
    s.add_argument("--detail"); s.set_defaults(fn=cmd_finish)
    s = sub.add_parser("nuget-props"); s.add_argument("--out", required=True); s.set_defaults(fn=cmd_nuget_props)
    s = sub.add_parser("parse-dotnet"); s.add_argument("--log", required=True); s.add_argument("--exit-code", type=int, required=True)
    s.add_argument("--only", action="append"); s.add_argument("--rename", type=lambda x: dict(p.split("=") for p in x.split(",")))
    s.set_defaults(fn=cmd_parse_dotnet)
    s = sub.add_parser("parse-trx"); s.add_argument("--check", default="PR-06"); s.add_argument("--glob", action="append", required=True)
    s.add_argument("--expect", action="append")
    s.add_argument("--projects", choices=("security", "unit"),
                   help="also expect every test project of this kind (guard.yml security_test_projects); none found is a FAIL")
    s.set_defaults(fn=cmd_parse_trx)
    s = sub.add_parser("test-projects"); s.add_argument("--kind", choices=("security", "unit"), required=True)
    s.set_defaults(fn=cmd_test_projects)
    s = sub.add_parser("job-status", help="apply the verdict's rules to one job's checks; exit non-zero if one would block")
    s.add_argument("--check", action="append", required=True); s.add_argument("--workflow", default="pr-gate")
    s.add_argument("--event", default=os.environ.get("GITHUB_EVENT_NAME", "pull_request")); s.add_argument("--job")
    s.add_argument("--results", default=str(RESULTS)); s.add_argument("--findings")
    s.add_argument("--max-annotations", type=int, default=50); s.set_defaults(fn=cmd_job_status)
    s = sub.add_parser("parse-gitleaks"); s.add_argument("--report", action="append", required=True, help="mode=path"); s.set_defaults(fn=cmd_parse_gitleaks)
    s = sub.add_parser("keyfiles"); s.set_defaults(fn=cmd_keyfiles)
    s = sub.add_parser("parse-semgrep"); s.add_argument("--report", required=True); s.add_argument("--diff-aware", action="store_true")
    s.add_argument("--baseline"); s.set_defaults(fn=cmd_parse_semgrep)
    s = sub.add_parser("parse-checkov"); s.add_argument("--report", required=True); s.add_argument("--baseline")
    s.add_argument("--dir", default="infra", help="the folder Checkov scanned (-d), for repo-relative finding paths")
    s.set_defaults(fn=cmd_parse_checkov)
    s = sub.add_parser("bicep-guard"); s.set_defaults(fn=cmd_bicep_guard)
    s = sub.add_parser("wf-guard"); s.set_defaults(fn=cmd_wf_guard)
    s = sub.add_parser("currency"); s.add_argument("--check", default="PR-09"); s.add_argument("--changed", action="store_true"); s.set_defaults(fn=cmd_currency)
    s = sub.add_parser("estate"); s.add_argument("check"); s.add_argument("--aw-state"); s.add_argument("--manifest", default="harness/tools/advisory-watch/stack-manifest.yml")
    s.set_defaults(fn=cmd_estate)
    s = sub.add_parser("aggregate"); s.add_argument("--workflow", required=True); s.add_argument("--event", required=True)
    s.add_argument("--results", default=str(RESULTS)); s.add_argument("--out-dir", required=True); s.add_argument("--dashboard-note")
    s.add_argument("--findings", help="findings sidecar folder (display only)")
    s.set_defaults(fn=cmd_aggregate)
    s = sub.add_parser("notify"); s.add_argument("--workflow", required=True); s.add_argument("--event", required=True)
    s.add_argument("--verdict"); s.add_argument("--payloads", action="append"); s.add_argument("--archive", required=True); s.add_argument("--state")
    s.add_argument("--rows-verdict", help="verdict.json used only for dashboard rows (no payloads)")
    s.set_defaults(fn=cmd_notify)
    s = sub.add_parser("heartbeat"); s.add_argument("--url-env", default="HEARTBEAT_URL"); s.add_argument("--archive", required=True)
    s.set_defaults(fn=cmd_heartbeat)
    s = sub.add_parser("history"); s.add_argument("--verdict", required=True); s.add_argument("--archive", required=True)
    s.add_argument("--history", required=True); s.add_argument("--keep-days", type=int, default=30); s.set_defaults(fn=cmd_history)
    a = ap.parse_args(argv)
    try:
        return a.fn(a)
    except policy.PolicyError as exc:
        print(f"harness configuration error: {exc}", file=sys.stderr)
        return 3


if __name__ == "__main__":
    sys.exit(main())
