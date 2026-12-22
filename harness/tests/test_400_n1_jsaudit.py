"""PR-01-JS (group N1): npm and yarn audit from the lock file. Offline: every audit run is fed from
the recorded output in harness/github/pr-gate/PR-01-JS-npm-audit/fixtures; nothing reaches the network."""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from datetime import date
from pathlib import Path

import pytest

from harnesslib import jsaudit, policy, result

HARNESS = Path(__file__).resolve().parents[1]
LIB = HARNESS / "lib"
FIX = HARNESS / "github" / "pr-gate" / "PR-01-JS-npm-audit" / "fixtures"
TODAY = date(2026, 12, 22)
GH_RUNTIME = "GHSA-2C7Q-9M4V-HX3P"   # High, runtime (synthetic)
GH_DEV = "GHSA-6F8W-R2X9-CQJM"       # Critical, build-only (synthetic)

NPM_LOCK = {"name": "app", "lockfileVersion": 3, "requires": True, "packages": {"": {"name": "app"}}}


def fixture_runner(runtime: str, full: str, calls: list | None = None):
    """runner(argv, cwd): the runtime-only fixture when the command narrows to runtime packages."""
    def run(argv, cwd):
        if calls is not None:
            calls.append((list(argv), Path(cwd)))
        narrowed = "--omit=dev" in argv or "--groups" in argv or "production" in argv
        return 1, (FIX / (runtime if narrowed else full)).read_text(), ""
    return run


def npm_app(root: Path, deps=None, dev=None, sub: str = "web") -> Path:
    d = root / sub if sub else root
    d.mkdir(parents=True, exist_ok=True)
    pkg = {"name": "app", "version": "1.0.0"}
    if deps:
        pkg["dependencies"] = deps
    if dev:
        pkg["devDependencies"] = dev
    (d / "package.json").write_text(json.dumps(pkg))
    (d / "package-lock.json").write_text(json.dumps(NPM_LOCK))
    return d


def sup_file(tmp_path: Path, entries: list[dict]) -> Path:
    import yaml
    p = tmp_path / "suppressions.yml"
    p.write_text(yaml.safe_dump({"suppressions": entries}))
    return p


def entry(**over):
    e = {"id": "JS-1", "check": "PR-01-JS", "finding": GH_RUNTIME, "reason": "no fixed version yet; input is validated",
         "owner": "[Dev lead]", "approved_by": "[Security owner]", "severity": "high",
         "created": "2026-12-20", "expires": "2027-01-10"}
    e.update(over)
    return e


def decide(rep: jsaudit.Report, mode: str = "block-new") -> str:
    if rep.status != "FAIL":
        return rep.status
    return policy.parse_mode("PR-01-JS", {"mode": mode}).decide("FAIL", rep.new, rep.backlog, TODAY)


# ---------------------------------------------------------------- parsing every format


@pytest.mark.parametrize("name,expect", [
    ("npm-runtime.json", {(GH_RUNTIME, "synth-parser", "high"), ("GHSA-8VJR-W5C3-Q2FM", "synth-format", "moderate")}),
    ("npm-all.json", {(GH_RUNTIME, "synth-parser", "high"), ("GHSA-8VJR-W5C3-Q2FM", "synth-format", "moderate"),
                      (GH_DEV, "synth-minimatch", "critical")}),
    ("yarn-classic-all.ndjson", {(GH_RUNTIME, "synth-parser", "high"), (GH_DEV, "synth-minimatch", "critical")}),
    ("yarn-berry-all.ndjson", {(GH_RUNTIME, "synth-parser", "high"), (GH_DEV, "synth-minimatch", "critical")}),
    ("npm-clean.json", set()),
])
def test_parse_audit_formats(name, expect):
    got = {(a.ghsa, a.package, a.severity) for a in jsaudit.parse_audit((FIX / name).read_text())}
    assert got == expect


def test_parse_npm6_advisories_object():
    text = json.dumps({"advisories": {"1": {"module_name": "synth-old", "severity": "critical", "title": "t",
                                            "url": "https://github.com/advisories/GHSA-2c7q-9m4v-hx3p"}}, "metadata": {}})
    [a] = jsaudit.parse_audit(text)
    assert (a.ghsa, a.package, a.severity) == (GH_RUNTIME, "synth-old", "critical")


@pytest.mark.parametrize("text", ["", "not json", (FIX / "npm-error.json").read_text(), '{"type":"error","data":"boom"}',
                                  '{"unrelated": true}'])
def test_unreadable_or_failed_audit_is_an_error(text):
    with pytest.raises(jsaudit.AuditError):
        jsaudit.parse_audit(text)


def test_commands_read_the_lock_only_and_narrow_to_runtime():
    assert jsaudit.commands("npm", True) == ["npm", "audit", "--json", "--package-lock-only",
                                             "--registry=https://registry.npmjs.org/", "--omit=dev"]
    assert "--omit=dev" not in jsaudit.commands("npm", False)
    assert jsaudit.commands("yarn-classic", True)[-3:] == ["--groups", "dependencies", "optionalDependencies"]
    assert jsaudit.commands("yarn-berry", True)[-2:] == ["--environment", "production"]
    assert jsaudit.commands("yarn-berry", False)[:3] == ["yarn", "npm", "audit"]
    with pytest.raises(jsaudit.AuditError):
        jsaudit.commands("pnpm", True)


def test_audit_env_switches_install_scripts_off_and_audit_on():
    env = jsaudit.audit_env({"npm_config_audit": "false", "npm_config_ignore_scripts": "false"})
    assert env["npm_config_ignore_scripts"] == "true" and env["npm_config_audit"] == "true"
    assert env["YARN_ENABLE_SCRIPTS"] == "false"


def test_the_registry_is_pinned_whatever_the_repo_says():
    env = jsaudit.audit_env({"npm_config_registry": "https://example.invalid/", "YARN_NPM_REGISTRY_SERVER": "x"})
    assert env["npm_config_registry"] == "https://registry.npmjs.org/"
    assert env["YARN_REGISTRY"] == env["YARN_NPM_REGISTRY_SERVER"] == "https://registry.yarnpkg.com"
    assert env["YARN_NPM_AUDIT_REGISTRY"] == "https://registry.npmjs.org"
    assert "--registry=https://registry.npmjs.org/" in jsaudit.commands("npm", False)
    cmd = jsaudit.commands("yarn-classic", False)
    assert cmd[cmd.index("--registry") + 1] == "https://registry.yarnpkg.com"


def test_missing_tool_is_an_audit_error(monkeypatch, tmp_path):
    monkeypatch.setattr(jsaudit.shutil, "which", lambda name: None)
    with pytest.raises(jsaudit.AuditError, match="not installed"):
        jsaudit.subprocess_runner(["npm", "audit"], tmp_path)


# ---------------------------------------------------------------- the tree


def test_vendored_and_installed_folders_are_skipped(tmp_path):
    npm_app(tmp_path, deps={"a": "1"}, sub="src/Web")
    for vendored in ("node_modules/x", "src/Web/wwwroot/lib/jquery", "vendor/y", "src/Web/node_modules/z", "dist/q"):
        (tmp_path / vendored).mkdir(parents=True)
        (tmp_path / vendored / "package.json").write_text('{"dependencies": {"b": "1"}}')
    assert jsaudit.manifests(tmp_path) == ["src/Web/package.json"]


def test_workspace_package_uses_the_lock_above_it(tmp_path):
    npm_app(tmp_path, deps={"a": "1"}, sub="")
    (tmp_path / "package.json").write_text('{"workspaces": ["packages/*"], "dependencies": {"a": "1"}}')
    (tmp_path / "packages" / "ui").mkdir(parents=True)
    (tmp_path / "packages" / "ui" / "package.json").write_text('{"dependencies": {"b": "1"}}')
    targets, findings = jsaudit.plan(tmp_path)
    assert [(t.lock, t.manager, t.manifests) for t in targets] == [
        ("package-lock.json", "npm", ["package.json", "packages/ui/package.json"])]
    assert findings == []


def test_yarn_lock_kinds(tmp_path):
    (tmp_path / "a").mkdir()
    (tmp_path / "a" / "package.json").write_text("{}")
    (tmp_path / "a" / "yarn.lock").write_text("# THIS IS AN AUTOGENERATED FILE.\n# yarn lockfile v1\n")
    (tmp_path / "b").mkdir()
    (tmp_path / "b" / "package.json").write_text("{}")
    (tmp_path / "b" / "yarn.lock").write_text("__metadata:\n  version: 8\n")
    targets, _ = jsaudit.plan(tmp_path)
    assert {t.lock: t.manager for t in targets} == {"a/yarn.lock": "yarn-classic", "b/yarn.lock": "yarn-berry"}


def test_missing_lock_file(tmp_path):
    (tmp_path / "rt").mkdir()
    (tmp_path / "rt" / "package.json").write_text('{"dependencies": {"a": "^1"}}')
    (tmp_path / "dev").mkdir()
    (tmp_path / "dev" / "package.json").write_text('{"devDependencies": {"a": "^1"}}')
    (tmp_path / "none").mkdir()
    (tmp_path / "none" / "package.json").write_text('{"scripts": {"build": "x"}}')
    (tmp_path / "pn").mkdir()
    (tmp_path / "pn" / "package.json").write_text('{"dependencies": {"a": "^1"}}')
    (tmp_path / "pn" / "pnpm-lock.yaml").write_text("lockfileVersion: '9.0'\n")
    targets, findings = jsaudit.plan(tmp_path)
    assert targets == []
    got = {(f.file, f.kind, f.blocks) for f in findings}
    assert got == {("rt/package.json", "lock-missing", True), ("dev/package.json", "lock-missing", False),
                   ("pn/package.json", "lock-not-read", True)}
    rep = jsaudit.run(tmp_path, None, TODAY, runner=lambda *a: pytest.fail("nothing to audit"))
    assert rep.status == "FAIL" and rep.reason == "lock_file_missing" and decide(rep) == "block"


def test_a_lock_above_counts_only_for_its_workspaces(tmp_path):
    # Tooling at the root (its own lock), an app below with runtime dependencies and no lock.
    (tmp_path / "package.json").write_text('{"devDependencies": {"prettier": "3"}}')
    (tmp_path / "package-lock.json").write_text(json.dumps(NPM_LOCK))
    (tmp_path / "src" / "Web").mkdir(parents=True)
    (tmp_path / "src" / "Web" / "package.json").write_text('{"dependencies": {"synth-parser": "2.0.0"}}')
    targets, findings = jsaudit.plan(tmp_path)
    assert [t.manifests for t in targets] == [["package.json"]]
    assert [(f.file, f.kind, f.blocks) for f in findings] == [("src/Web/package.json", "lock-missing", True)]
    # Listed as a workspace (array, or yarn's {packages: [...]}, or a ** pattern): the root lock pins it.
    for ws in (["src/*"], {"packages": ["src/Web"]}, ["src/**"]):
        (tmp_path / "package.json").write_text(json.dumps({"workspaces": ws}))
        targets, findings = jsaudit.plan(tmp_path)
        assert [t.manifests for t in targets] == [["package.json", "src/Web/package.json"]] and findings == [], ws


def test_a_folder_that_looks_vendored_counts_when_it_has_its_own_lock(tmp_path):
    npm_app(tmp_path, deps={"a": "1"}, sub="vendor/own-app")
    (tmp_path / "dist" / "copy").mkdir(parents=True)
    (tmp_path / "dist" / "copy" / "package.json").write_text('{"dependencies": {"b": "1"}}')
    (tmp_path / "bin" / "tool").mkdir(parents=True)
    (tmp_path / "bin" / "tool" / "package.json").write_text('{"dependencies": {"b": "1"}}')
    (tmp_path / "bin" / "tool" / "pnpm-lock.yaml").write_text("x")
    assert jsaudit.manifests(tmp_path) == ["bin/tool/package.json", "vendor/own-app/package.json"]


def test_nothing_to_audit_is_not_a_pass(tmp_path):
    (tmp_path / "package.json").write_text('{"name": "x", "scripts": {"lint": "x"}}')
    rep = jsaudit.run(tmp_path, None, TODAY, runner=lambda *a: pytest.fail("no audit"))
    assert (rep.status, rep.reason) == ("NOT_RUN", result.NOT_CONFIGURED)


def test_no_package_json_is_not_configured(tmp_path):
    (tmp_path / "node_modules" / "x").mkdir(parents=True)
    (tmp_path / "node_modules" / "x" / "package.json").write_text("{}")
    rep = jsaudit.run(tmp_path, None, TODAY, runner=lambda *a: pytest.fail("no audit"))
    assert (rep.status, rep.reason) == ("NOT_RUN", result.NOT_CONFIGURED)


@pytest.mark.parametrize("name,text,found", [
    (".npmrc", "registry=https://registry.npmjs.org/\naudit=false\n", True),
    (".npmrc", "audit = FALSE # quiet\n", True),
    (".npmrc", "audit=true\n", False),
    (".npmrc", "; audit=false\n", False),
    (".yarnrc.yml", "npmAuditIgnoreAdvisories:\n  - 1100001\n", True),
    (".yarnrc.yml", "npmAuditExcludePackages: [synth-parser]\n", True),
    (".yarnrc.yml", "nodeLinker: node-modules\n", False),
])
def test_audit_switched_off_in_the_repo(tmp_path, name, text, found):
    npm_app(tmp_path, deps={"a": "1"})
    (tmp_path / "web" / name).write_text(text)
    hits = jsaudit.audit_switched_off(tmp_path)
    assert bool(hits) is found
    if found:
        assert hits[0].blocks and hits[0].file == f"web/{name}"


# ---------------------------------------------------------------- the decision


def test_runtime_high_is_new_and_build_only_critical_is_backlog(tmp_path):
    npm_app(tmp_path, deps={"synth-parser": "2.0.0"}, dev={"synth-bundler": "1.0.0"})
    calls = []
    rep = jsaudit.run(tmp_path, None, TODAY, runner=fixture_runner("npm-runtime.json", "npm-all.json", calls))
    assert rep.status == "FAIL" and rep.reason == "npm_audit_high_or_critical"
    assert (rep.new, rep.backlog) == (1, 1)
    kinds = {(f.kind, f.advisory.ghsa) for f in rep.findings}
    assert kinds == {("runtime", GH_RUNTIME), ("build-only", GH_DEV)}
    assert all("synth-format" not in f.message for f in rep.findings)       # moderate is not this check's
    # npm runs in a clean copy of web/ (lock and package files only, no .npmrc: FXR3 GS3-2)
    assert len(calls) == 2 and all(c[1] != tmp_path.resolve() / "web" and c[1].parent.name.startswith("harness-js-audit-")
                                   and c[1].name == "web" for c in calls)   # the copy keeps the repo's layout
    assert decide(rep) == "block"


def test_build_only_alone_warns_under_block_new(tmp_path):
    npm_app(tmp_path, deps={"left": "1"}, dev={"synth-minimatch": "3.0.1"})
    rep = jsaudit.run(tmp_path, None, TODAY, runner=fixture_runner("npm-dev-only-runtime.json", "npm-dev-only-all.json"))
    assert rep.status == "FAIL" and rep.reason == "npm_audit_build_only" and (rep.new, rep.backlog) == (0, 1)
    assert decide(rep) == "warn"
    assert decide(rep, "block") == "block"


@pytest.mark.parametrize("runtime,full", [("yarn-classic-runtime.ndjson", "yarn-classic-all.ndjson"),
                                          ("yarn-berry-runtime.ndjson", "yarn-berry-all.ndjson")])
def test_yarn_runtime_and_build_only(tmp_path, runtime, full):
    (tmp_path / "package.json").write_text('{"dependencies": {"synth-parser": "2.0.0"}}')
    lock = "__metadata:\n  version: 8\n" if "berry" in runtime else "# yarn lockfile v1\n"
    (tmp_path / "yarn.lock").write_text(lock)
    calls = []
    rep = jsaudit.run(tmp_path, None, TODAY, runner=fixture_runner(runtime, full, calls))
    assert (rep.new, rep.backlog) == (1, 1) and decide(rep) == "block"
    assert calls[0][0][0] == "yarn"


def test_clean_lock_passes(tmp_path):
    npm_app(tmp_path, deps={"a": "1"})
    rep = jsaudit.run(tmp_path, None, TODAY, runner=fixture_runner("npm-clean.json", "npm-clean.json"))
    assert (rep.status, rep.reason, rep.audited) == ("PASS", "ok", ["web/package-lock.json"])


def test_audit_failure_is_error_never_pass(tmp_path):
    npm_app(tmp_path, deps={"a": "1"})
    rep = jsaudit.run(tmp_path, None, TODAY, runner=lambda argv, cwd: (1, (FIX / "npm-error.json").read_text(), "npm error"))
    assert rep.status == "ERROR" and rep.reason == "audit_could_not_run" and "ENOLOCK" not in rep.reason
    assert "web/package-lock.json" in rep.detail

    def missing(argv, cwd):
        raise jsaudit.AuditError("npm is not installed on this runner")
    rep = jsaudit.run(tmp_path, None, TODAY, runner=missing)
    assert rep.status == "ERROR" and "not installed" in rep.detail


# ---------------------------------------------------------------- suppressions


def test_active_suppression_hides_the_advisory(tmp_path):
    npm_app(tmp_path, deps={"synth-parser": "2.0.0"})
    sup = sup_file(tmp_path, [entry()])
    rep = jsaudit.run(tmp_path, sup, TODAY, runner=fixture_runner("npm-runtime.json", "npm-runtime.json"))
    assert rep.status == "PASS" and rep.suppressed and "JS-1" in rep.suppressed[0]
    assert "expiring" not in rep.detail       # 19 days left; the window is 14
    sup = sup_file(tmp_path, [entry(expires="2027-01-01")])
    rep = jsaudit.run(tmp_path, sup, TODAY, runner=fixture_runner("npm-runtime.json", "npm-runtime.json"))
    assert rep.status == "PASS" and "expiring: JS-1" in rep.detail
    # Lower-case GHSA in the entry matches too.
    sup = sup_file(tmp_path, [entry(finding=GH_RUNTIME.lower(), expires="2027-01-15")])
    assert jsaudit.run(tmp_path, sup, TODAY, runner=fixture_runner("npm-runtime.json", "npm-runtime.json")).status == "PASS"


def test_expired_suppression_blocks(tmp_path):
    npm_app(tmp_path, deps={"synth-parser": "2.0.0"})
    sup = sup_file(tmp_path, [entry(created="2026-11-01", expires="2026-11-30")])
    rep = jsaudit.run(tmp_path, sup, TODAY, runner=fixture_runner("npm-runtime.json", "npm-runtime.json"))
    assert rep.status == "FAIL" and decide(rep) == "block"
    assert {f.kind for f in rep.findings} == {"runtime", "suppression"}
    assert any("expired on 2026-11-30" in f.message for f in rep.findings)


def test_expired_suppression_blocks_even_when_the_advisory_is_gone(tmp_path):
    npm_app(tmp_path, deps={"a": "1"})
    sup = sup_file(tmp_path, [entry(created="2026-11-01", expires="2026-11-30")])
    rep = jsaudit.run(tmp_path, sup, TODAY, runner=fixture_runner("npm-clean.json", "npm-clean.json"))
    assert rep.status == "FAIL" and rep.reason == "suppression_invalid" and decide(rep) == "block"


def test_understated_severity_is_not_applied(tmp_path):
    npm_app(tmp_path, deps={"a": "1"}, dev={"synth-bundler": "1"})
    sup = sup_file(tmp_path, [entry(finding=GH_DEV, severity="low", expires="2027-03-01")])
    rep = jsaudit.run(tmp_path, sup, TODAY, runner=fixture_runner("npm-dev-only-runtime.json", "npm-dev-only-all.json"))
    assert rep.status == "FAIL" and not rep.suppressed and "not applied" in rep.detail


@pytest.mark.parametrize("over,why", [
    ({"approved_by": ""}, "missing approved_by"),
    ({"approved_by": "[dev lead]"}, "approver must not be the owner"),
    ({"finding": "1100001"}, "GHSA id"),
    ({"finding": "GHSA-2c7q-9m4v-hx3p:synth-parser"}, "GHSA id"),
    ({"severity": "urgent"}, "severity must be"),
    ({"created": "2026-12-30"}, "in the future"),
    ({"severity": "critical", "expires": "2027-01-10"}, "at most 7 days"),
    ({"expires": "2026-12-01", "created": "2026-12-10"}, "after expires"),
    ({"reason": ""}, "missing reason"),
])
def test_invalid_suppression_is_never_applied_and_blocks(tmp_path, over, why):
    s = jsaudit.load_suppressions(sup_file(tmp_path, [entry(**over)]), TODAY)
    assert not s.active and len(s.problems) == 1 and why in s.problems[0].message and s.problems[0].blocks


def test_other_checks_entries_are_left_alone_and_duplicates_refused(tmp_path):
    s = jsaudit.load_suppressions(sup_file(tmp_path, [
        {"id": "N-1", "check": "PR-01", "finding": "x"}, entry(), entry(id="JS-2")]), TODAY)
    assert list(s.active) == [GH_RUNTIME] and len(s.problems) == 1 and "second suppression" in s.problems[0].message
    assert jsaudit.load_suppressions(tmp_path / "missing.yml", TODAY).active == {}
    assert jsaudit.finding_problem(GH_DEV) == "" and jsaudit.finding_problem("CVE-2026-1")


# ---------------------------------------------------------------- the result file and the command


def test_write_result_and_findings(tmp_path):
    npm_app(tmp_path / "repo", deps={"synth-parser": "2.0.0"}, dev={"synth-bundler": "1"})
    rep = jsaudit.run(tmp_path / "repo", None, TODAY, runner=fixture_runner("npm-runtime.json", "npm-all.json"))
    r = jsaudit.write(rep, tmp_path / "results", tmp_path / "findings")
    back = result.read(tmp_path / "results" / "PR-01-JS.result")
    assert (back.status, back.new_findings, back.backlog_findings, r.status) == ("FAIL", 1, 1, "FAIL")
    found = result.read_findings(tmp_path / "findings", "PR-01-JS")
    assert {f["package"] for f in found} == {"synth-parser", "synth-minimatch"}
    assert all(f["file"] == "web/package-lock.json" for f in found)

    (tmp_path / "empty").mkdir()
    rep = jsaudit.run(tmp_path / "empty", None, TODAY)
    jsaudit.write(rep, tmp_path / "results", tmp_path / "findings")
    back = result.read(tmp_path / "results" / "PR-01-JS.result")
    assert back.not_configured and not (tmp_path / "findings" / "PR-01-JS.json").exists()


def test_main_writes_the_result(tmp_path, monkeypatch):
    npm_app(tmp_path, deps={"synth-parser": "2.0.0"})
    monkeypatch.setattr(jsaudit, "subprocess_runner", fixture_runner("npm-runtime.json", "npm-runtime.json"))
    monkeypatch.setattr(jsaudit.paths, "setting", lambda name: tmp_path / "no-such" / name)
    a = argparse.Namespace(check="PR-01-JS", root=str(tmp_path), results_dir=str(tmp_path / "out" / "results"),
                           findings_dir="")
    assert jsaudit.main(a) == 0
    back = result.read(tmp_path / "out" / "results" / "PR-01-JS.result")
    assert back.status == "FAIL" and back.reason == "npm_audit_high_or_critical"
    assert (tmp_path / "out" / "findings" / "PR-01-JS.json").is_file()


def test_main_unexpected_error_stays_error(tmp_path, monkeypatch):
    npm_app(tmp_path, deps={"a": "1"})
    monkeypatch.setattr(jsaudit, "run", lambda *a, **k: 1 / 0)
    a = argparse.Namespace(check="PR-01-JS", root=str(tmp_path), results_dir=str(tmp_path / "r"), findings_dir="")
    jsaudit.main(a)
    back = result.read(tmp_path / "r" / "PR-01-JS.result")
    assert (back.status, back.reason) == ("ERROR", "harness_error")


def test_cli_on_a_repo_without_javascript_is_not_configured(tmp_path):
    env = {k: v for k, v in os.environ.items() if not k.startswith(("HARNESS_", "GITHUB_"))}
    env.update({"PYTHONPATH": str(LIB), "HARNESS_HOME": str(HARNESS), "HARNESS_REPO_ROOT": str(tmp_path)})
    p = subprocess.run([sys.executable, "-m", "harnesslib", "js-audit"], env=env, capture_output=True, text=True,
                       cwd=str(tmp_path))
    assert p.returncode == 0, p.stderr
    back = result.read(tmp_path / "harness-out" / "results" / "PR-01-JS.result")
    assert back.status == "NOT_RUN" and back.not_configured


def test_fixture_app_has_a_lock_file_the_check_reads():
    repo = HARNESS.parent
    targets, findings = jsaudit.plan(repo / "fixture-app")
    assert [t.lock for t in targets] == ["src/Fixture.Web/package-lock.json"] and findings == []
