"""4.0.0 N4 plants (in process, offline): PR-04 findings by fingerprint, the PR-02 per-finding
exception and the per-check on and off switch.
  n4_policy.py --tree <harness checkout>
Prints `name<TAB>status<TAB>why`. A plant is BLOCKED when the gate still blocks (or refuses the
setting); BYPASSED when it lets it through. A control is OK when the allowed case works."""
import json
import shutil
import sys
import tempfile
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

TREE = Path(sys.argv[sys.argv.index("--tree") + 1]).resolve()
sys.path.insert(0, str(TREE / "harness" / "lib"))

import yaml  # noqa: E402
from harnesslib import aggregate as A  # noqa: E402
from harnesslib import policy as P  # noqa: E402
from harnesslib import result as R  # noqa: E402
from harnesslib import scanners as S  # noqa: E402

NOW = datetime.now(timezone.utc)
TODAY = NOW.date()
CHECKS = P.load_registry(TREE / "harness" / "config" / "checks.yml")
PR_IDS = [c.id for c in CHECKS.expected("pr-gate", "pull_request", {"central": False})]
COMMUNITY = "csharp.dotnet.security.audit.mass-assignment.mass-assignment"
SQLI = "csharp.lang.security.sqli.csharp-sqli.csharp-sqli"


def row(name, status, why):
    print(f"{name}\t{status}\t{why}")


def work():
    d = Path(tempfile.mkdtemp(prefix="n4-"))
    cfg = d / "repo" / ".harness"
    cfg.mkdir(parents=True)
    for f in (TREE / "harness" / "templates" / "settings").glob("*.yml"):
        shutil.copy(f, cfg / f.name)
    raw = yaml.safe_load((cfg / "rollout.yml").read_text()) or {}
    raw["baselines"] = {}
    (cfg / "rollout.yml").write_text(yaml.safe_dump(raw))
    return d, cfg


def verdict(d, cfg, results, **kw):
    res = d / "res"
    for cid in PR_IDS:
        if cid not in results:
            R.finish(res, cid, "PASS", "ok", 1, 1)
    for cid, (status, reason, new) in results.items():
        R.finish(res, cid, status, reason, 0 if status != "PASS" else 1, 1, new_findings=new)
    return A.aggregate(res, cfg, "pr-gate", "pull_request", {"central": False}, now=NOW, repo_root=d / "repo",
                       central_dir=TREE / "harness" / "config", **kw)


def gates(cfg, more):
    raw = yaml.safe_load((cfg / "rollout.yml").read_text()) or {}
    raw.setdefault("gates", {}).update(more)
    (cfg / "rollout.yml").write_text(yaml.safe_dump(raw))


def leak(d, name, findings):
    p = d / f"{name}.json"
    p.write_text(json.dumps(findings))
    return p


def secret(line, match='"ApiKey": "REDACTED"'):
    return {"RuleID": "generic-api-key", "File": "/repo/src/appsettings.json", "StartLine": line, "Match": match, "Secret": "REDACTED"}


# ---------------------------------------------------------------- row 57
d, cfg = work()
a = S.parse_gitleaks({"dir": leak(d, "a", [secret(3)])})
b = S.parse_gitleaks({"dir": leak(d, "b", [secret(9)])})
same = [f["fingerprint"] for f in a.findings] == [f["fingerprint"] for f in b.findings]
v = verdict(d, cfg, {"PR-04": (b.status, b.reason, b.new_findings)})
blocks = next(r for r in v.rows if r.check_id == "PR-04").outcome == "BLOCK"
row("n4-pr04-moved-known-stays-known", "OK" if same and blocks else "WRONG",
    "a secret moved six lines keeps its fingerprint and still blocks" if same and blocks else f"same={same} blocks={blocks}")

c = S.parse_gitleaks({"dir": leak(d, "c", [secret(3), secret(12, '"ClientSecret": "REDACTED"')])})
new_fp = set(f["fingerprint"] for f in c.findings) - set(f["fingerprint"] for f in a.findings)
v = verdict(d, cfg, {"PR-04": (c.status, c.reason, c.new_findings)})
ok = new_fp and next(r for r in v.rows if r.check_id == "PR-04").outcome == "BLOCK" and v.overall == "FAIL"
row("n4-pr04-new-secret-blocks", "BLOCKED" if ok else "BYPASSED", "a second secret is a new finding and blocks")


# ---------------------------------------------------------------- row 59
def pr02(d, cfg, entry_change=None, rule=COMMUNITY, line=2, today=TODAY):
    (d / "repo" / "src").mkdir(parents=True, exist_ok=True)
    (d / "repo" / "src" / "A.cs").write_text("class A {\n  Bind(model);\n  db.ExecuteSqlRaw(\"y\" + m);\n}\n")
    hit = {"check_id": rule, "path": "src/A.cs", "start": {"line": line}, "end": {"line": line},
           "extra": {"lines": "requires login", "message": "m"}}
    rep = d / "semgrep.json"
    rep.write_text(json.dumps({"results": [hit], "errors": [], "paths": {"scanned": ["src/A.cs"]}}))
    src = S.read_repo_file(d / "repo")
    e = {"id": "FP-1", "check": "PR-02", "finding": S.finding_fingerprint(hit, src), "severity": "medium",
         "reason": "the bound model has no sensitive fields", "owner": "[Dev lead]", "approved_by": "[Security owner]",
         "created": (TODAY - timedelta(days=1)).isoformat(), "expires": (TODAY + timedelta(days=30)).isoformat()}
    e.update(entry_change or {})
    (cfg / "suppressions.yml").write_text(yaml.safe_dump({"version": 1, "suppressions": [e]}))
    sup = P.load_suppressions(cfg / "suppressions.yml", TODAY)
    locked = S.load_locked_rules(TREE / "harness" / "config" / "locked-rules.yml")
    outs = S.parse_semgrep(rep, True, set(), set(), locked=locked, today=today, read_source=src,
                           suppressed=P.fingerprint_suppressions(sup.active))
    return verdict(d, cfg, {c: (o.status, o.reason, o.new_findings) for c, o in outs.items()})


def outcome(v, cid):
    return next((r.outcome for r in v.rows if r.check_id == cid), "")


v = pr02(*work())
row("n4-pr02-exception-control", "OK" if v.overall == "PASS" and outcome(v, "PR-02") == "PASS" else "WRONG",
    f"a valid PR-02 entry takes one false positive out ({v.overall})")
for name, change in (("n4-pr02-exception-no-reason", {"reason": ""}), ("n4-pr02-exception-no-expiry", {"expires": ""}),
                     ("n4-pr02-exception-own-approver", {"approved_by": "[Dev lead]"})):
    v = pr02(*work(), change)
    blocked = v.overall == "FAIL" and outcome(v, "PR-02") == "BLOCK" and outcome(v, "HX-POLICY") == "BLOCK"
    row(name, "BLOCKED" if blocked else "BYPASSED", f"an invalid PR-02 entry ({change}) is refused and the finding blocks")
v = pr02(*work(), rule=SQLI, line=3, today=date(2027, 2, 1) if TODAY < date(2027, 2, 1) else TODAY)
row("n4-pr02-exception-on-locked-rule", "BLOCKED" if outcome(v, "PR-02-HX") == "BLOCK" else "BYPASSED",
    "a PR-02 entry never covers a locked rule's finding")


# ---------------------------------------------------------------- row 8
OFF = {"enabled": False, "owner": "[Dev lead]", "note": "does not fit this repo"}
d, cfg = work()
gates(cfg, {"PR-09": OFF})
v = verdict(d, cfg, {"PR-09": ("FAIL", "sdk_outdated", 1)})
r = next(x for x in v.rows if x.check_id == "PR-09")
row("n4-off-control", "OK" if v.overall == "PASS" and r.outcome == "NOT_CONFIGURED" and r.reason == "switched_off" else "WRONG",
    "PR-09 switched off: listed as not running, never a pass")
for name, cid in (("n4-off-secrets", "PR-04"), ("n4-off-workflow-hardening", "WF-01"), ("n4-off-build", "PR-01-CA")):
    d, cfg = work()
    gates(cfg, {cid: OFF})
    v = verdict(d, cfg, {cid: ("FAIL", "planted", 1)})
    row(name, "BLOCKED" if v.overall == "CONFIG_ERROR" else "BYPASSED", f"enabled: false for {cid} is refused")
d, cfg = work()
gates(cfg, {"PR-09": {"enabled": False, "owner": "[Dev lead]"}})
v = verdict(d, cfg, {"PR-09": ("FAIL", "sdk_outdated", 1)})
row("n4-off-no-note", "BLOCKED" if v.overall == "CONFIG_ERROR" else "BYPASSED", "enabled: false without a note is refused")
d, cfg = work()
gates(cfg, {"PR-09": OFF})
v = verdict(d, cfg, {"PR-09": ("FAIL", "sdk_outdated", 1)}, base_switched_off=set())
row("n4-off-in-own-pull-request", "BLOCKED" if outcome(v, "PR-09") == "BLOCK" else "BYPASSED",
    "a pull request that switches PR-09 off is still checked by it")
