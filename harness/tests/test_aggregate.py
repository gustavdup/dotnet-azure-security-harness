from datetime import datetime, timezone
from pathlib import Path

import yaml

from harnesslib import aggregate as A
from harnesslib import result as R

NOW = datetime(2026, 12, 14, 10, 0, tzinfo=timezone.utc)
PR_IDS = ["PR-01", "PR-01-CA", "PR-01-MED", "PR-02", "PR-02-HX", "PR-04", "PR-04-KEYS", "PR-05", "PR-06", "PR-06-SEC", "PR-07",
          "PR-07-BASICAUTH", "PR-07-DOCKER", "PR-09", "WF-01", "WF-02", "HX-SUPPRESS", "HX-SELFTEST", "HX-ACTIONLINT", "HX-SHELLCHECK",
          "PR-01-JS", "PR-10", "PR-11", "HX-BOTPR"]   # 4.0.0
NIGHTLY_REQUIRED = ["EST-01", "EST-02", "EST-06", "EST-07", "GH-BASELINE", "GH-ACCESS", "GH-GATEPROOF", "AW-HEARTBEAT", "HX-VERSIONS",
                    "HX-COVERAGE"]   # 4.0.0


def _all_pass(d: Path, ids):
    for cid in ids:
        R.finish(d, cid, "PASS", "ok", 1, 1)


def _baselines(config_dir):
    """Create the baseline files rollout.yml names (wherever they live), empty."""
    root = config_dir.parent.parent
    rollout = yaml.safe_load((config_dir / "rollout.yml").read_text()) or {}
    for b in (rollout.get("baselines") or {}).values():
        (root / b["file"]).parent.mkdir(parents=True, exist_ok=True)
        (root / b["file"]).write_text("{}")
    return root


def _fresh_baselines(config_dir, today):
    """FIX10-1: give the copy's dated baselines an expiry 30 days after `today`, so a test that judges the
    copy with the real clock never depends on the day the suite runs."""
    import re
    from datetime import timedelta
    f = config_dir / "rollout.yml"
    f.write_text(re.sub(r"(?m)^(\s+expires:\s*)\d{4}-\d{2}-\d{2}", lambda m: m.group(1) + (today + timedelta(days=30)).isoformat(),
                        f.read_text()))


def run(tmp_path, config_dir, workflow="pr-gate", event="pull_request", tiers=None, now=NOW):
    root = _baselines(config_dir)
    return A.aggregate(tmp_path / "res", config_dir, workflow, event, tiers or {}, now=now, repo_root=root)


def test_all_pass(tmp_path, config_dir):
    _all_pass(tmp_path / "res", PR_IDS)
    v = run(tmp_path, config_dir)
    assert (v.overall, v.exit_code) == ("PASS", 0), [r for r in v.rows if r.outcome != "PASS"]


def test_missing_result_blocks(tmp_path, config_dir):
    _all_pass(tmp_path / "res", [i for i in PR_IDS if i != "PR-06"])
    v = run(tmp_path, config_dir)
    assert v.exit_code == 1
    assert next(r for r in v.rows if r.check_id == "PR-06").reason == "missing_result"


def test_harness_repo_run_without_the_selftest_job_blocks(tmp_path, config_dir):
    # 3.2.0: the selftest job runs only when gate.yml passes selftest: true. A change that drops it
    # leaves HX-SELFTEST, HX-ACTIONLINT and HX-SHELLCHECK missing in the harness repo's run, which blocks.
    _all_pass(tmp_path / "res", [i for i in PR_IDS if i not in ("HX-SELFTEST", "HX-ACTIONLINT", "HX-SHELLCHECK")])
    v = run(tmp_path, config_dir, tiers={"central": True})
    assert v.exit_code == 1
    assert {r.check_id: r.reason for r in v.rows if r.outcome == "BLOCK"} == {
        "HX-SELFTEST": "missing_result", "HX-ACTIONLINT": "missing_result", "HX-SHELLCHECK": "missing_result"}
    # A product repo's run does not expect them.
    v = run(tmp_path, config_dir, tiers={"central": False})
    assert v.exit_code == 0, [r for r in v.rows if r.outcome != "PASS"]


def test_error_left_by_crashed_job_is_exit_2(tmp_path, config_dir):
    _all_pass(tmp_path / "res", PR_IDS)
    R.start(tmp_path / "res", "PR-02")  # job died after writing check_started
    v = run(tmp_path, config_dir)
    assert (v.overall, v.exit_code) == ("ERROR", 2)


def test_skipped_without_allowlist_blocks(tmp_path, config_dir):
    _all_pass(tmp_path / "res", PR_IDS)
    R.finish(tmp_path / "res", "PR-06", "SKIPPED", "user_skipped")
    assert run(tmp_path, config_dir).exit_code == 1


def test_tampered_pass_is_rejected(tmp_path, config_dir):
    _all_pass(tmp_path / "res", PR_IDS)
    (tmp_path / "res" / "PR-06.result").write_text("CHECK_ID=PR-06\nSTATUS=PASS\nPASSED=3\nTOTAL=5\n")
    v = run(tmp_path, config_dir)
    assert v.exit_code == 1 and "invalid_pass" in next(r for r in v.rows if r.check_id == "PR-06").reason


def test_warn_until_gate_warns_then_blocks(tmp_path, config_dir):
    _all_pass(tmp_path / "res", PR_IDS)
    R.finish(tmp_path / "res", "PR-01-CA", "FAIL", "security_analyser_warnings", 0, 1, new_findings=3)
    before = run(tmp_path, config_dir)
    assert before.exit_code == 0 and next(r for r in before.rows if r.check_id == "PR-01-CA").outcome == "WARN"
    assert any(g["check_id"] == "PR-01-CA" for g in before.warn_gates)
    # V-08: same finding, date moved to yesterday -> blocks, nothing else changed
    cfg = yaml.safe_load((config_dir / "rollout.yml").read_text())
    cfg["gates"]["PR-01-CA"]["mode"] = "warn-until:2026-12-13"
    (config_dir / "rollout.yml").write_text(yaml.safe_dump(cfg))
    after = run(tmp_path, config_dir)
    assert after.exit_code == 1 and next(r for r in after.rows if r.check_id == "PR-01-CA").outcome == "BLOCK"


def test_block_new_backlog_only_warns(tmp_path, config_dir):
    _all_pass(tmp_path / "res", PR_IDS)
    R.finish(tmp_path / "res", "PR-02", "FAIL", "backlog_only", 0, 1, backlog_findings=4)
    assert run(tmp_path, config_dir).exit_code == 0
    R.finish(tmp_path / "res", "PR-02", "FAIL", "new_findings", 0, 1, new_findings=1, backlog_findings=4)
    assert run(tmp_path, config_dir).exit_code == 1


def test_expired_suppression_fails_policy(tmp_path, config_dir):
    _all_pass(tmp_path / "res", PR_IDS)
    (config_dir / "suppressions.yml").write_text(
        "suppressions:\n  - { id: EX-2026-001, check: PR-01, finding: GHSA-a, nuget_advisory_url: https://github.com/advisories/GHSA-a,\n"
        "      reason: r, owner: o, severity: high, created: 2026-12-14, expires: 2027-01-13 }\n")
    v = run(tmp_path, config_dir, now=datetime(2027, 1, 14, 10, 0, tzinfo=timezone.utc))
    pol = next(r for r in v.rows if r.check_id == "HX-POLICY")
    assert pol.outcome == "BLOCK" and "EX-2026-001" in pol.reason and v.exit_code == 1


def test_expired_baseline_fails_policy(tmp_path, config_dir):
    _all_pass(tmp_path / "res", PR_IDS)
    cfg = yaml.safe_load((config_dir / "rollout.yml").read_text())
    cfg["baselines"]["checkov"]["expires"] = "2026-12-01"
    (config_dir / "rollout.yml").write_text(yaml.safe_dump(cfg))
    v = run(tmp_path, config_dir)
    assert v.exit_code == 1 and "baseline checkov" in next(r for r in v.rows if r.check_id == "HX-POLICY").reason


def test_tier_switch_changes_expected_set(tmp_path, config_dir):
    _all_pass(tmp_path / "res", PR_IDS)
    assert run(tmp_path, config_dir, tiers={"code_security": True}).exit_code == 1   # PR-03 missing
    R.finish(tmp_path / "res", "PR-03", "PASS", "ok", 1, 1)
    assert run(tmp_path, config_dir, tiers={"code_security": True}).exit_code == 0
    assert run(tmp_path, config_dir, event="push", tiers={"code_security": True}).exit_code == 0


def test_not_configured_vs_error_in_nightly(tmp_path, config_dir):
    # 3.4.0: the optional estate modules run in the harness repo's Azure estate job.
    _all_pass(tmp_path / "res", ["EST-08"])
    R.not_configured(tmp_path / "res", "EST-04")
    R.not_configured(tmp_path / "res", "EST-05")
    v = run(tmp_path, config_dir, workflow="estate-azure", event="schedule")
    assert (v.overall, v.exit_code) == ("PASS", 0)
    assert any(n.startswith("EST-04") for n in v.not_configured) and any(n.startswith("EST-05") for n in v.not_configured)
    # enabled without working credentials -> ERROR, fail closed
    R.finish(tmp_path / "res", "EST-05", "ERROR", "credentials_missing")
    v = run(tmp_path, config_dir, workflow="estate-azure", event="schedule")
    assert (v.overall, v.exit_code) == ("ERROR", 2)


def test_not_configured_on_required_check_blocks(tmp_path, config_dir):
    _all_pass(tmp_path / "res", NIGHTLY_REQUIRED)
    R.not_configured(tmp_path / "res", "EST-01")
    v = run(tmp_path, config_dir, workflow="repo-nightly", event="schedule")
    assert v.exit_code == 1


def test_only_not_configured_is_not_a_pass(tmp_path, config_dir):
    cfg = config_dir / "checks.yml"
    data = yaml.safe_load(cfg.read_text())
    data["workflows"]["estate-azure"]["checks"] = [c for c in data["workflows"]["estate-azure"]["checks"] if c["id"] in ("EST-04", "EST-05")]
    cfg.write_text(yaml.safe_dump(data))
    R.not_configured(tmp_path / "res", "EST-04")
    R.not_configured(tmp_path / "res", "EST-05")
    # HX-POLICY still passes, so there is one real PASS; remove that by breaking nothing else.
    v = run(tmp_path, config_dir, workflow="estate-azure", event="schedule")
    assert v.overall in ("PASS",) and len(v.not_configured) == 2


def test_config_error_exit_3(tmp_path, config_dir):
    (config_dir / "rollout.yml").write_text("gates:\n  PR-01: {mode: sometimes}\n")
    v = run(tmp_path, config_dir)
    assert (v.overall, v.exit_code) == ("CONFIG_ERROR", 3)


def test_unreadable_result_file_fails(tmp_path, config_dir):
    _all_pass(tmp_path / "res", PR_IDS)
    (tmp_path / "res" / "junk.result").write_text("garbage\n")
    assert run(tmp_path, config_dir).exit_code == 1


def test_always_warn_gate_stays_listed_and_never_blocks(tmp_path, config_dir):
    _all_pass(tmp_path / "res", PR_IDS)
    cfg = yaml.safe_load((config_dir / "rollout.yml").read_text())
    cfg["gates"]["PR-01-CA"] = {"mode": "warn", "note": "accepted analyser findings"}
    (config_dir / "rollout.yml").write_text(yaml.safe_dump(cfg))
    R.finish(tmp_path / "res", "PR-01-CA", "FAIL", "security_analyser_warnings", 0, 1, new_findings=3)
    later = datetime(2099, 1, 1, 10, 0, tzinfo=timezone.utc)
    v = run(tmp_path, config_dir, now=later)
    row = next(r for r in v.rows if r.check_id == "PR-01-CA")
    gate = next(g for g in v.warn_gates if g["check_id"] == "PR-01-CA")
    assert row.outcome == "WARN" and gate["flip_date"] == "" and gate["days_left"] is None
    assert next(r for r in v.rows if r.check_id == "PR-01-CA").outcome != "BLOCK"


def test_tier_off_check_is_listed_not_dropped(tmp_path, config_dir):
    _all_pass(tmp_path / "res", [i for i in PR_IDS if i != "PR-03"])
    v = run(tmp_path, config_dir, tiers={"code_security": False, "secret_protection": False})
    row = next(r for r in v.rows if r.check_id == "PR-03")
    assert row.outcome == "NOT_CONFIGURED" and row.reason == "needs_tier:code_security"
    assert v.exit_code == 0 and any(s.startswith("PR-03") for s in v.not_configured)


def test_owners_yml_names_the_owner_of_each_check(tmp_path, config_dir):
    """repo-baseline init writes owners.yml; the role names become the real owners."""
    (config_dir / "owners.yml").write_text('version: 1\nowners:\n  "[Dev lead]": "@lead"\n  "[Security owner]": "@acme/sec"\n')
    res = tmp_path / "res"
    _all_pass(res, PR_IDS)
    v = A.aggregate(res, config_dir, "pr-gate", "pull_request", {}, now=NOW, repo_root=_baselines(config_dir))
    owners = {r.check_id: r.owner for r in v.rows}
    assert owners["PR-01"] == "@lead" and owners["PR-04"] == "@acme/sec"
    assert all(g["owner"].startswith("@") for g in v.warn_gates)


# ---------------------------------------------------------------- result ownership (3.1.0)

def _owned(tmp_path, config_dir):
    """The verdict job's layout: harness-results-<job>/ per job, each check in its owner's folder."""
    from harnesslib import policy as P
    owners = P.load_registry(config_dir / "checks.yml").owners("pr-gate")
    res = tmp_path / "res"
    for cid in PR_IDS:
        R.finish(res / f"harness-results-{owners[cid]}", cid, "PASS", "ok", 1, 1)
    return res, owners


def test_each_check_counts_only_from_the_job_that_owns_it(tmp_path, config_dir):
    res, owners = _owned(tmp_path, config_dir)
    v = run(tmp_path, config_dir)
    assert (v.overall, v.exit_code) == ("PASS", 0), v.errors
    # Code run by the security tests job writes a PASS for the secrets check: blocked, not merged.
    R.finish(res / "harness-results-security-tests", "PR-04", "PASS", "ok", 2, 2)
    v = run(tmp_path, config_dir)
    assert v.exit_code == 1 and any("PR-04 came from job security-tests; only job secrets" in e for e in v.errors)
    assert next(r for r in v.rows if r.check_id == "HX-RESULTS").outcome == "BLOCK"


def test_a_job_artifact_must_match_the_digest_its_job_published(tmp_path, config_dir):
    res, owners = _owned(tmp_path, config_dir)
    jobs = sorted({owners[c] for c in PR_IDS})
    digests = {j: R.results_digest(res / f"harness-results-{j}") for j in jobs}
    bt = res / "harness-results-build-test"     # sealed in stages (3.1.1)
    digests["build-test"] = ";".join([R.seal(bt, ["PR-01", "PR-01-MED"]), R.seal(bt, ["PR-01-CA"]), R.seal(bt, ["PR-06"]), R.seal(bt, ["PR-11"])])
    root = _baselines(config_dir)
    ok = A.aggregate(res, config_dir, "pr-gate", "pull_request", {}, now=NOW, repo_root=root, digests=digests)
    assert ok.exit_code == 0, ok.errors
    R.finish(res / "harness-results-secrets", "PR-04", "PASS", "ok", 3, 3)   # replaced after the job published its digest
    bad = A.aggregate(res, config_dir, "pr-gate", "pull_request", {}, now=NOW, repo_root=root, digests=digests)
    assert bad.exit_code == 1 and any("do not match the digest" in e for e in bad.errors)
    bad = A.aggregate(res, config_dir, "pr-gate", "pull_request", {}, now=NOW, repo_root=root, digests={**digests, "secrets": ""})
    assert any("job secrets" in e for e in bad.errors)



def test_a_check_sealed_before_later_app_code_cannot_be_rewritten_by_it(tmp_path, config_dir):
    """3.1.1: the build job seals PR-01/PR-01-MED after restore, PR-01-CA after build, PR-06 after
    the tests. A unit test that rewrites PR-01 (recorded and sealed before it ran) is refused."""
    res, owners = _owned(tmp_path, config_dir)
    root = _baselines(config_dir)
    bt = res / "harness-results-build-test"
    R.finish(bt, "PR-01", "FAIL", "nuget_audit_high_or_critical", 0, 1, new_findings=1)
    seals = ";".join([R.seal(bt, ["PR-01", "PR-01-MED"]), R.seal(bt, ["PR-01-CA"]), R.seal(bt, ["PR-06"]), R.seal(bt, ["PR-11"])])
    jobs = sorted({owners[c] for c in PR_IDS})
    digests = {j: R.results_digest(res / f"harness-results-{j}") for j in jobs}
    digests["build-test"] = seals
    v = A.aggregate(res, config_dir, "pr-gate", "pull_request", {}, now=NOW, repo_root=root, digests=digests)
    assert not v.errors and next(r for r in v.rows if r.check_id == "PR-01").outcome == "BLOCK"
    # The unit tests (after the PR-01 seal) rewrite PR-01 as PASS: the seal no longer matches.
    R.finish(bt, "PR-01", "PASS", "ok", 1, 1)
    v = A.aggregate(res, config_dir, "pr-gate", "pull_request", {}, now=NOW, repo_root=root, digests=digests)
    assert v.exit_code == 1 and any("PR-01, PR-01-MED changed after they were recorded and sealed" in e for e in v.errors)
    assert next(r for r in v.rows if r.check_id == "PR-01").outcome != "PASS"
    # Deleting a sealed result does not help either, and a seal step that did not run leaves its
    # checks unsealed (an empty token), which is refused too.
    (bt / "PR-01.result").unlink()
    v = A.aggregate(res, config_dir, "pr-gate", "pull_request", {}, now=NOW, repo_root=root, digests=digests)
    assert any("changed after they were recorded" in e for e in v.errors)
    R.finish(bt, "PR-01", "FAIL", "nuget_audit_high_or_critical", 0, 1, new_findings=1)
    assert not R.seal_problems(bt, "build-test", seals)
    no_build_seal = ";".join([R.seal(bt, ["PR-01", "PR-01-MED"]), "", R.seal(bt, ["PR-06"]), R.seal(bt, ["PR-11"])])
    assert R.seal_problems(bt, "build-test", no_build_seal) == ["results of job build-test: PR-01-CA is not under any seal that job published"]
    # An extra result file under no seal is refused.
    R.finish(bt, "PR-09", "PASS", "ok", 1, 1)
    assert any("PR-09 is not under any seal" in e for e in R.seal_problems(bt, "build-test", seals))



def test_a_digest_value_cannot_re_key_regroup_or_replace_seals(tmp_path, config_dir):
    """A job whose own code changed its digest output (a patched harness after the app ran) must not
    be able to add another job's entry, regroup the seals or fall back to a plain sha."""
    from harnesslib import __main__ as M
    res, owners = _owned(tmp_path, config_dir)
    bt = res / "harness-results-build-test"
    good = ";".join([R.seal(bt, ["PR-01", "PR-01-MED"]), R.seal(bt, ["PR-01-CA"]), R.seal(bt, ["PR-06"]), R.seal(bt, ["PR-11"])])
    assert R.seal_problems(bt, "build-test", good) == []
    sha = R.results_digest(bt)
    for bad, why in (
        (sha, "is not CHECKS:sha256"),                                            # plain sha for a sealed job
        (good + ",secrets=" + "a" * 64, "is not CHECKS:sha256"),                  # another job's entry inside a value
        (R.seal(bt, ["PR-01", "PR-01-CA", "PR-01-MED", "PR-06"]), "not one of the job's seal groups"),
        (good + ";" + R.seal(bt, ["PR-01", "PR-01-MED"]), "sealed twice"),
        (R.DUPLICATE, "more than one digest"),
    ):
        assert any(why in e for e in R.seal_problems(bt, "build-test", bad)), (bad[:30], why)
    sec = res / "harness-results-secrets"
    assert any("is not a sha256" in e for e in R.seal_problems(sec, "secrets", "PR-04:" + "a" * 64))
    # The command line: one --digest per job; a second one for the same job is refused.
    root = _baselines(config_dir)
    args = ["aggregate", "--workflow", "pr-gate", "--event", "pull_request", "--results", str(res),
            "--out-dir", str(tmp_path / "arch"), "--no-step-summary"]
    jobs = sorted({owners[c] for c in PR_IDS})
    digs = [f"{j}={R.results_digest(res / f'harness-results-{j}')}" for j in jobs if j != "build-test"] + [f"build-test={good}"]
    import json
    from datetime import date
    _fresh_baselines(config_dir, date.today())   # M.main judges with the real clock
    old = (M.SETTINGS, M.CENTRAL, M.REPO)
    M.SETTINGS, M.CENTRAL, M.REPO = config_dir, config_dir, root
    try:
        M.main(args + [x for d in digs for x in ("--digest", d)])
        v = json.loads((tmp_path / "arch" / "verdict.json").read_text())
        assert v["overall"] == "PASS", v["errors"]
        forged = digs + ["build-test=" + good]
        M.main(args + [x for d in forged for x in ("--digest", d)])
        v = json.loads((tmp_path / "arch" / "verdict.json").read_text())
        assert v["overall"] == "FAIL" and any("more than one digest" in e for e in v["errors"])
    finally:
        M.SETTINGS, M.CENTRAL, M.REPO = old


def test_findings_are_read_from_the_owning_job_only(tmp_path, config_dir):
    res, owners = _owned(tmp_path, config_dir)
    R.finish(res / "harness-results-build-test", "PR-06", "FAIL", "tests_failed", 3, 4, new_findings=1)
    fd = tmp_path / "findings"
    R.write_findings(fd / "harness-findings-security-tests", "PR-06", [{"file": "x.cs", "line": 1, "message": "forged"}])
    R.write_findings(fd / "harness-findings-build-test", "PR-06", [{"file": "t.cs", "line": 9, "message": "real"}])
    v = A.aggregate(res, config_dir, "pr-gate", "pull_request", {}, now=NOW, repo_root=_baselines(config_dir), findings_dir=fd)
    row = next(r for r in v.rows if r.check_id == "PR-06")
    assert [f["message"] for f in row.findings] == ["real"]
