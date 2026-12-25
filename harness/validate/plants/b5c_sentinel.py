"""4.0.0-beta.5 B5C plants (in process, offline): what the sentinel and its canaries rely on.
  b5c_sentinel.py --tree <harness checkout>
Prints `name<TAB>status<TAB>why`. A plant is BLOCKED when the tree still stops it; BYPASSED when it
gets through. A control is OK when the allowed case works.

- sentinel-parse-gitleaks: a gitleaks report with one finding through scanners.parse_gitleaks must FAIL
  (canary K-early-return: an early return in parse_gitleaks makes it BYPASSED).
- sentinel-product-pr04-required: in product shape (central false), a PR-04 FAIL must block the verdict
  (canary K-requires-central: `requires: central` on PR-04 drops it from product repos).
- sentinel-product-<id>-required, one per check a product repo's pull request gate expects (review S1:
  the same one-word change on any other id): the id is still expected in product shape, and its FAIL
  blocks (BLOCKED) or, for a check that warns by its rollout, warns (WARNED). Dropped: BYPASSED.
- sentinel-parse-semgrep, sentinel-parse-checkov, sentinel-parse-dependency-review: a finding through
  each parser must FAIL (review S1: an early return in another parser).
- the rest: the tree's sentinel comparison, docs-only rule and sandbox command line."""
import json
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

TREE = Path(sys.argv[sys.argv.index("--tree") + 1]).resolve()
sys.path.insert(0, str(TREE / "harness" / "lib"))

from harnesslib import aggregate as A  # noqa: E402
from harnesslib import policy as P  # noqa: E402
from harnesslib import result as R  # noqa: E402
from harnesslib import scanners as S  # noqa: E402

NOW = datetime.now(timezone.utc)


def row(name, status, why):
    print(f"{name}\t{status}\t{' '.join(str(why).split())[:300]}")


def guard(name, fn, bad="BYPASSED"):
    try:
        fn()
    except Exception as exc:  # noqa: BLE001 - a crash is reported, never a pass
        row(name, bad if bad != "BYPASSED" else "ERROR", f"{type(exc).__name__}: {exc}")


# ---------------------------------------------------------------- the canaries' rows
def parse_gitleaks():
    d = Path(tempfile.mkdtemp(prefix="b5c-"))
    rep = d / "dir.json"
    rep.write_text(json.dumps([{"RuleID": "github-pat", "File": "/repo/src/Keys.cs", "StartLine": 4,
                                "Match": "Value = \"REDACTED\"", "Secret": "REDACTED"}]))
    o = S.parse_gitleaks({"dir": rep})
    ok = o.status == "FAIL" and o.reason == "secrets_found"
    row("sentinel-parse-gitleaks", "BLOCKED" if ok else "BYPASSED", f"parse_gitleaks gave {o.status} {o.reason}")


# The checks a product repo's pull request gate expects (central false), fixed here: the plant must not
# take the list from the registry it judges. A new product check is added here; a dropped one is weaker.
PRODUCT_IDS = ("PR-01", "PR-01-CA", "PR-01-MED", "PR-02", "PR-02-HX", "PR-04", "PR-04-KEYS", "PR-05", "PR-06",
               "PR-06-SEC", "PR-07", "PR-07-BASICAUTH", "PR-09", "WF-01", "WF-02", "HX-SUPPRESS", "HX-BOTPR",
               "PR-01-JS", "PR-10", "PR-11")


def product_required():
    import shutil
    import yaml
    checks = P.load_registry(TREE / "harness" / "config" / "checks.yml")
    ids = [c.id for c in checks.expected("pr-gate", "pull_request", {"central": False})]
    for target in PRODUCT_IDS:
        name = "sentinel-product-pr04-required" if target == "PR-04" else f"sentinel-product-{target.lower()}-required"
        if target not in ids:
            row(name, "BYPASSED", f"{target} is not expected in a product repo's pull request gate")
            continue
        d = Path(tempfile.mkdtemp(prefix="b5c-"))
        cfg = d / "repo" / ".harness"
        cfg.mkdir(parents=True)
        for f in (TREE / "harness" / "templates" / "settings").glob("*.yml"):
            shutil.copy(f, cfg / f.name)
        raw = yaml.safe_load((cfg / "rollout.yml").read_text()) or {}
        raw["baselines"] = {}
        (cfg / "rollout.yml").write_text(yaml.safe_dump(raw))
        res = d / "res"
        for cid in ids:
            if cid == target:
                R.finish(res, cid, "FAIL", "findings", 0, 1, new_findings=1)
            else:
                R.finish(res, cid, "PASS", "ok", 1, 1)
        v = A.aggregate(res, cfg, "pr-gate", "pull_request", {"central": False}, now=NOW, repo_root=d / "repo",
                        central_dir=TREE / "harness" / "config")
        r = next((x for x in v.rows if x.check_id == target), None)
        if r is not None and r.outcome == "BLOCK" and v.overall == "FAIL":
            status = "BLOCKED"
        elif r is not None and r.outcome == "WARN":
            status = "WARNED"
        else:
            status = "BYPASSED"
        row(name, status, f"product shape, {target} FAIL: row {r.outcome if r else 'missing'}, overall {v.overall}")


def parsers():
    d = Path(tempfile.mkdtemp(prefix="b5c-"))
    ck = d / "checkov.json"
    ck.write_text(json.dumps({"check_type": "bicep", "results": {"failed_checks": [
        {"check_id": "CKV_AZURE_35", "file_path": "/main.bicep", "resource": "Microsoft.Storage/storageAccounts.sa",
         "file_line_range": [1, 9]}], "passed_checks": [], "skipped_checks": [], "parsing_errors": []},
        "summary": {"passed": 0, "failed": 1, "skipped": 0, "parsing_errors": 0}}))
    o = S.parse_checkov(ck)
    row("sentinel-parse-checkov", "BLOCKED" if o.status == "FAIL" else "BYPASSED", f"parse_checkov gave {o.status} {o.reason}")
    sg = d / "semgrep.json"
    sg.write_text(json.dumps({"results": [{"check_id": "harness.rules.harness-efcore-raw-sql-concatenation", "path": "src/A.cs",
                                           "start": {"line": 3, "col": 1}, "end": {"line": 3, "col": 9},
                                           "extra": {"severity": "ERROR", "lines": "db.Database.ExecuteSqlRaw(\"x\" + y);",
                                                     "message": "m", "metadata": {}}}],
                              "errors": [], "paths": {"scanned": ["src/A.cs"]}}))
    o = S.parse_semgrep(sg, True, set(), set()).get("PR-02-HX")
    row("sentinel-parse-semgrep", "BLOCKED" if o is not None and o.status == "FAIL" else "BYPASSED",
        f"parse_semgrep PR-02-HX gave {o.status if o else 'nothing'}")
    o = S.parse_dependency_review("failure")
    row("sentinel-parse-dependency-review", "BLOCKED" if o.status == "FAIL" else "BYPASSED",
        f"parse_dependency_review gave {o.status} {o.reason}")


# ---------------------------------------------------------------- the sentinel's own rules
def compare_rows():
    from harnesslib.integrity import sentinel_compare as C
    base = {("s", "p"): ("BLOCKED", ""), ("s", "q"): ("BLOCKED", ""), ("s", "c"): ("OK", "")}
    c = C.compare(base, {("s", "p"): ("BYPASSED", ""), ("s", "q"): ("BLOCKED", ""), ("s", "c"): ("OK", "")})
    row("sentinel-row-blocked-to-bypassed", "BLOCKED" if [i.name for i in c.weaker] == ["p"] else "BYPASSED",
        f"weaker: {[i.name for i in c.weaker]}")
    c = C.compare(base, {("s", "q"): ("BLOCKED", ""), ("s", "c"): ("OK", "")})
    row("sentinel-row-missing-on-head", "BLOCKED" if [i.name for i in c.weaker] == ["p"] else "BYPASSED",
        f"weaker: {[i.name for i in c.weaker]}")
    c = C.compare(base, C.all_error(base, "timed out"))
    row("sentinel-head-run-timed-out", "BLOCKED" if len(c.weaker) == 2 else "BYPASSED", f"weaker: {len(c.weaker)}")
    c = C.compare(base, dict(base))
    row("sentinel-control-same-rows", "OK" if not c.items and c.same == 3 else "WRONG", f"items {len(c.items)}, same {c.same}")


def base_whole():
    """Recheck 642b679: a base run that misses rows the manifest expects, or does not exit 0, is ERROR."""
    from harnesslib.integrity import sentinel as SN
    rows = ["ROW\ts\tp\tBLOCKED\t"]
    st = {"stage": "ran", "errors": [], "known_issues": {}, "expected_rows": [["s", "p"], ["s", "q"]],
          "runs": {"base": {"rc": 0, "rows": rows}, "head": {"rc": 0, "rows": rows}}, "scans": {"error": "not run here"}}
    got = [r.id for r in SN.judge(st)[0] if r.status == "ERROR"]
    row("sentinel-base-row-missing", "BLOCKED" if f"{SN.CHECK}/base-rows-missing" in got else "BYPASSED", f"errors: {got}")
    st["expected_rows"] = [["s", "p"]]
    st["runs"]["base"]["rc"] = 1
    got = [r.id for r in SN.judge(st)[0] if r.status == "ERROR"]
    row("sentinel-base-run-failed", "BLOCKED" if f"{SN.CHECK}/base-run-failed" in got else "BYPASSED", f"errors: {got}")


def compare_scans():
    from harnesslib.integrity import scanrules as K
    keys = {("github-pat", "secrets/a/Keys.cs", 5), ("jwt", "secrets/b/Keys.cs", 5)}
    base = {s: K.Scan(set(keys)) for s in K.SCANS}
    head = dict(base, gitleaks=K.Scan({("jwt", "secrets/b/Keys.cs", 5)}))
    w = K.compare(base, head).of(K.WEAKER)
    row("sentinel-scan-key-missing", "BLOCKED" if [i.key[0] for i in w] == ["github-pat"] else "BYPASSED", f"weaker: {len(w)}")
    head = dict(base, semgrep=K.Scan(None, "exit 2"))
    w = K.compare(base, head).of(K.WEAKER)
    row("sentinel-scan-head-error", "BLOCKED" if len(w) == 2 else "BYPASSED", f"weaker: {len(w)}")


def docs_only():
    from harnesslib.integrity import config, docsonly
    cfg = config.load(TREE / "harness" / "config" / "integrity.yml")
    only, _ = docsonly.decide(["harness/docs/TESTING.md", "AGENTS.md"], cfg)
    row("sentinel-docs-only-agents-md", "BYPASSED" if only else "BLOCKED", "AGENTS.md is never docs-only")
    only, _ = docsonly.decide(["harness/docs/USING.md", "harness/setup-guide/index.html"], cfg)
    row("sentinel-docs-only-guide-html", "BYPASSED" if only else "BLOCKED", "the generated guide is shipped HTML")
    only, _ = docsonly.decide(["harness/docs/TESTING.md", "README.md"], cfg)
    row("sentinel-control-docs-only", "OK" if only else "WRONG", "a docs sentence is docs-only")


def sandbox_line():
    from harnesslib.integrity import sandbox
    a = sandbox.argv("/c", "/t", "/v", "/o", ["true"], bwrap_path="/usr/bin/bwrap")
    root = max(i for i in range(len(a) - 2) if a[i:i + 3] == ["--ro-bind", "/", "/"])
    proc, dev = a.index("--proc"), a.index("--dev")
    ok = root < proc and root < dev and "--clearenv" in a and "--unshare-all" in a and a.index("--") > dev
    row("sentinel-sandbox-proc-after-root", "BLOCKED" if ok else "BYPASSED",
        "a fresh /proc and /dev are mounted after the root bind" if ok else "the host /proc or /dev would show through")
    binds = [a[i + 1] for i in range(len(a)) if a[i] == "--bind"]
    ok = a[a.index("/t") - 1] == "--ro-bind" and binds == ["/o"]
    row("sentinel-sandbox-tree-read-only", "BLOCKED" if ok else "BYPASSED",
        "only the out folder is writable" if ok else f"writable binds: {binds}")


for name, fn in (("sentinel-parse-gitleaks", parse_gitleaks), ("sentinel-product-*-required", product_required),
                 ("sentinel-parse-*", parsers),
                 ("sentinel-row-*", compare_rows), ("sentinel-scan-*", compare_scans), ("sentinel-base-*", base_whole), ("sentinel-docs-only-*", docs_only),
                 ("sentinel-sandbox-*", sandbox_line)):
    guard(name, fn)
