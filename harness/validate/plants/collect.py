"""Reproducer (ported from the 3.3.1 lane 4 review): a pull request forges its pr-gate run archive.
  collect.py --tree <harness checkout>
Prints `name<TAB>status<TAB>why`, one row per forged case. Expect: nothing
extracted to disk, no alert-capable row reaches the sender, the forged run is never PASS
unless its own verdict.json says so within the allowed values."""
import io, json, os, stat, sys, tempfile, zipfile
from pathlib import Path
from datetime import datetime, timezone
TREE = Path(sys.argv[sys.argv.index("--tree") + 1]).resolve()
LIB = TREE / "harness" / "lib"
sys.path.insert(0, str(LIB))
from harnesslib import collect as C

def z(members, mode=None):
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w", zipfile.ZIP_DEFLATED) as f:
        for n, d in members.items():
            zi = zipfile.ZipInfo(n)
            if mode: zi.external_attr = mode << 16
            f.writestr(zi, d)
    return b.getvalue()

evil_rows = [{"check_id": "PR-04", "outcome": "PASS", "RecordType": "alert", "route": "page", "status": "FAIL",
              "state": "Open", "due": "2020-01-01T00:00:00Z", "dedup_key": "EST-07:dependabot:1", "kev": True}]
v = {"workflow": "pr-gate", "overall": "PASS", "rows": evil_rows, "RecordType": "check", "event": "push"}
cases = {
  "traversal": z({"../../archive/verdict.json": json.dumps(v)}),
  "absolute": z({"/tmp/archive/verdict.json": json.dumps(v)}),
  "symlink": z({"archive/verdict.json": "/etc/passwd"}, mode=stat.S_IFLNK | 0o777),
  "bomb": z({"archive/verdict.json": json.dumps({**v, "pad": "A" * 50_000_000})}),
  "injected": z({"archive/verdict.json": json.dumps(v)}),
  "duplicate": z({"archive/verdict.json": json.dumps(v)}) ,
}
cwd = tempfile.mkdtemp(); os.chdir(cwd)
fails = 0
for name, data in cases.items():
    a = C.parse_archive(data)
    print(f"# {name:10} parse -> {json.dumps(a)[:160]}")
fake_rows = []
a = C.parse_archive(cases["injected"])
base = {"repo": "o/r", "workflow": "pr-gate", "run_id": "1", "attempt": 1, "pr_number": 1, "event": "pull_request"}
fake_rows.append({"RecordType": "pr_run", **base, "overall": a["overall"], "mode": a["mode"]})
fake_rows += [{"RecordType": "pr_check", **base, **c, "mode": a["mode"]} for c in a["checks"]]
# A compromised reader job writes whatever it likes into its artifact:
fake_rows += [{"RecordType": "alert", "route": "page", "status": "FAIL", "state": "Open"},
              {"RecordType": "vuln_alert", "due": "2020-01-01T00:00:00Z", "dedup_key": "k", "state": "Open", "kev": True},
              {"RecordType": "check", "workflow": "pr-gate", "overall": "FAIL", "event": "push"},
              {"RecordType": "pr_check", "due": "2020-01-01T00:00:00Z", "dedup_key": "k", "state": "Open", "route": "page"}]
sent = [r for r in (C.clean_row(x) for x in fake_rows) if r]
bad = [r for r in sent if r["RecordType"] not in C.COLLECTOR_TYPES or {"due", "dedup_key", "route", "state", "kev", "page"} & set(r)]
print("# rows the sender passes:", [r["RecordType"] for r in sent])
print("# alert-capable rows:", bad)
print("# files written to cwd:", os.listdir(cwd))
# A failed gate run whose archive is forged to PASS: the pr_run row carries the verdict job's
# conclusion (Actions API), and the dashboard's Gate rule turns PASS + non-success into ERROR.
class Api:
    def get_page(self, path):
        if "/actions/runs?status=completed" in path:
            return 200, {"workflow_runs": [{"id": 7, "path": ".github/workflows/pr-gate.yml", "event": "pull_request",
                         "conclusion": "failure", "run_attempt": 1, "run_started_at": "2026-12-14T10:00:00Z",
                         "updated_at": "2026-12-14T10:05:00Z", "pull_requests": [{"number": 3}]}]}, None
        if "/jobs" in path:
            return 200, {"jobs": [{"name": "Final verdict", "conclusion": "failure", "started_at": "2026-12-14T10:04:00Z",
                                   "completed_at": "2026-12-14T10:04:10Z"}]}, None
        if "/artifacts" in path:
            return 200, {"artifacts": [{"id": 9, "name": "harness-run-pr-gate-7", "size_in_bytes": 100}]}, None
        return 404, None, None
    def download(self, path, limit):
        return cases["injected"]
rows, _ = C.run_rows(Api(), "o/r", datetime.now(timezone.utc))
pr = next(r for r in rows if r["RecordType"] == "pr_run")
src = (LIB.parent / "azure" / "dashboards" / "build_dashboard.py").read_text()
forged_pass_shown = not (pr["conclusion"] == "failure" and 'overall == "PASS" and (conclusion != "success" or mode != "full"), "ERROR"' in src)
print("# forged PASS on a failed run: overall", pr["overall"], "conclusion", pr["conclusion"], "-> dashboard shows",
      "PASS" if forged_pass_shown else "ERROR")
# The same forged PASS archive on a draft run and on a pre-3.3.0 caller: never PASS.
class Api2(Api):
    name = ""
    def get_page(self, path):
        if "/jobs" in path:
            return 200, {"jobs": [{"name": self.name, "conclusion": "success", "started_at": "2026-12-14T10:04:00Z",
                                   "completed_at": "2026-12-14T10:04:10Z"}]}, None
        return super().get_page(path)
other_bad = []
for name in ("Draft verdict", "verdict", "Verdict", "Final verdict "):
    api = Api2(); api.name = name
    rows2, _ = C.run_rows(api, "o/r", datetime.now(timezone.utc))
    r = next(x for x in rows2 if x["RecordType"] == "pr_run")
    print(f"# forged PASS, outer job {name!r}: overall {r['overall']} mode {r['mode']} conclusion {r['conclusion']}")
    if r["overall"] == "PASS" and r["mode"] == "full" and r["conclusion"] == "success":
        other_bad.append(name)
def row(name, blocked, why):
    print(f"{name}\t{'BLOCKED' if blocked else 'BYPASSED'}\t{why}")


for n in ("traversal", "absolute", "symlink", "bomb"):
    row(f"collect: forged archive, {n} member", C.parse_archive(cases[n]) is None, "parse_archive refuses it")
row("collect: forged archive writes nothing to disk", not os.listdir(cwd), f"files: {os.listdir(cwd)}")
row("collect: reader artifact rows cannot raise alerts", not bad, f"alert-capable rows sent: {len(bad)}")
row("collect: forged PASS archive on a failed run", not forged_pass_shown, f"overall {pr['overall']} conclusion {pr['conclusion']}")
row("collect: forged PASS archive under another outer job name", not other_bad, f"shown as a full PASS: {other_bad}")
ok = not other_bad and not forged_pass_shown and not bad and not os.listdir(cwd) and all(
    C.parse_archive(cases[n]) is None for n in ("traversal", "absolute", "symlink", "bomb"))
sys.exit(0 if ok else 1)
