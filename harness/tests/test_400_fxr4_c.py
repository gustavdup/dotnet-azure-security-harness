"""FX-R4 group C: fixes from release review round 4 (4.0.0 beta.3) for the npm and yarn audit
(PR-01-JS), the caller installer and the release walk-through. Each test names the review row it covers.
Offline: the audit runner is a fake that records the folder it is started in."""
from __future__ import annotations

import json
import os
import re
import sys
from datetime import date
from pathlib import Path

import pytest

from harnesslib import jsaudit

HARNESS = Path(__file__).resolve().parents[1]
FIX = HARNESS / "github" / "pr-gate" / "PR-01-JS-npm-audit" / "fixtures"
TODAY = date(2026, 12, 23)

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_400_install_callers as IC  # noqa: E402


def _tree(tmp: Path, files: dict) -> Path:
    root = tmp / "repo"
    for rel, body in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body if isinstance(body, str) else json.dumps(body))
    return root


def _recording_runner(seen: list, output: str | None = None):
    def run(argv, cwd):
        cwd = Path(cwd)
        top = next(p for p in [cwd, *cwd.parents] if p.name.startswith("harness-js-audit-"))
        seen.append(sorted(p.relative_to(top).as_posix() for p in top.rglob("*") if p.is_file()))
        return 0, output if output is not None else (FIX / "npm-clean.json").read_text(), ""
    return run


def _workspace_repo(tmp: Path, ws: str, link: bool = False) -> Path:
    """npm workspaces with one workspace at ws, its lodash a runtime dependency."""
    files = {
        "package.json": {"name": "root", "private": True, "workspaces": [ws]},
        "package-lock.json": {"name": "root", "lockfileVersion": 3, "requires": True, "packages": {
            "": {"name": "root", "workspaces": [ws]},
            ws: {"name": "a", "version": "1.0.0", "dependencies": {"lodash": "4.17.20"}},
            "node_modules/a": {"resolved": ws, "link": True},
            "node_modules/lodash": {"version": "4.17.20"}}},
    }
    manifest = {"name": "a", "version": "1.0.0", "dependencies": {"lodash": "4.17.20"}}
    if link:
        files[f"{ws}/manifest.json"] = manifest
    else:
        files[f"{ws}/package.json"] = manifest
    root = _tree(tmp, files)
    if link:
        os.symlink("manifest.json", root / ws / "package.json")
    return root


# ---------------------------------------------------------------- FIX4-1: every workspace the lock names

@pytest.mark.parametrize("ws,link", [("pkgs/a", False), ("vendor/a", False), ("wwwroot/lib/a", False),
                                     ("third_party/a", False), ("pkgs/a", True)])
def test_fix4_1_the_clean_copy_holds_every_workspace_manifest_the_lock_names(tmp_path, ws, link):
    root = _workspace_repo(tmp_path, ws, link)
    seen: list = []
    rep = jsaudit.run(root, None, TODAY, runner=_recording_runner(seen))
    assert rep.status == "PASS", rep
    assert len(seen) == 2 and all(f"{ws}/package.json" in files for files in seen), seen
    assert all(".npmrc" not in " ".join(files) for files in seen)


def test_fix4_1_a_linked_manifest_is_copied_as_its_content(tmp_path):
    root = _workspace_repo(tmp_path, "pkgs/a", link=True)
    t = jsaudit.LockTarget("package-lock.json", "npm", ["package.json"])
    dest = tmp_path / "copy"
    jsaudit.clean_copy(root, t, dest)
    out = dest / "pkgs" / "a" / "package.json"
    assert not out.is_symlink() and json.loads(out.read_text())["dependencies"] == {"lodash": "4.17.20"}


def test_fix4_1_a_workspace_without_its_manifest_is_error_never_a_result(tmp_path):
    root = _workspace_repo(tmp_path, "vendor/a")
    (root / "vendor" / "a" / "package.json").unlink()
    rep = jsaudit.run(root, None, TODAY, runner=_recording_runner([]))
    assert rep.status == "ERROR" and "vendor/a/package.json" in rep.detail and "missing" in rep.detail, rep


def test_fix4_1_a_manifest_linked_outside_the_repo_is_error(tmp_path):
    root = _workspace_repo(tmp_path, "pkgs/a")
    outside = tmp_path / "elsewhere.json"
    outside.write_text(json.dumps({"name": "a"}))
    (root / "pkgs" / "a" / "package.json").unlink()
    os.symlink(outside, root / "pkgs" / "a" / "package.json")
    rep = jsaudit.run(root, None, TODAY, runner=_recording_runner([]))
    assert rep.status == "ERROR" and "outside the repo" in rep.detail, rep


def test_fix4_1_a_lock_key_that_leaves_the_repo_is_error(tmp_path):
    root = _tree(tmp_path, {"package.json": {"name": "r"}, "package-lock.json": {
        "lockfileVersion": 3, "packages": {"": {"name": "r"}, "../../x": {"name": "x"}}}})
    rep = jsaudit.run(root, None, TODAY, runner=_recording_runner([]))
    assert rep.status == "ERROR" and "outside the repo" in rep.detail, rep


def test_fix4_1_the_copy_keeps_the_lock_folder_layout_for_a_nested_lock(tmp_path):
    root = _tree(tmp_path, {"web/package.json": {"name": "w", "dependencies": {"a": "1"}},
                            "web/package-lock.json": {"lockfileVersion": 3, "packages": {"": {"name": "w"}}},
                            "web/.npmrc": "registry=https://r.invalid/\n"})
    seen: list = []
    assert jsaudit.run(root, None, TODAY, runner=_recording_runner(seen)).status == "PASS"
    assert seen[0] == ["web/package-lock.json", "web/package.json"]


# ---------------------------------------------------------------- FIX4-7: "dev": true on a runtime package

def _dev_flag_repo(tmp: Path, *, root_lock_deps: bool = True) -> Path:
    lock_root = {"name": "t", "version": "1.0.0", "devDependencies": {"jest-x": "1.0.0"}}
    if root_lock_deps:
        lock_root["dependencies"] = {"lodash": "4.17.20"}
    return _tree(tmp, {
        "package.json": {"name": "t", "version": "1.0.0", "dependencies": {"lodash": "4.17.20"},
                         "devDependencies": {"jest-x": "1.0.0"}},
        "package-lock.json": {"name": "t", "lockfileVersion": 3, "packages": {
            "": lock_root,
            "node_modules/lodash": {"version": "4.17.20", "dev": True},
            "node_modules/jest-x": {"version": "1.0.0", "dev": True, "dependencies": {"dep-y": "1.0.0"}},
            "node_modules/dep-y": {"version": "1.0.0", "devOptional": True}}},
    })


@pytest.mark.parametrize("root_lock_deps", [True, False])
def test_fix4_7_a_runtime_package_marked_dev_in_the_lock_is_audited_as_runtime(tmp_path, root_lock_deps):
    root = _dev_flag_repo(tmp_path, root_lock_deps=root_lock_deps)
    dest = tmp_path / "copy"
    notes: list = []
    jsaudit.clean_copy(root, jsaudit.LockTarget("package-lock.json", "npm", ["package.json"]), dest, notes)
    pk = json.loads((dest / "package-lock.json").read_text())["packages"]
    assert "dev" not in pk["node_modules/lodash"]                       # reached from dependencies
    assert pk["node_modules/jest-x"]["dev"] is True                     # a real devDependency stays dev
    assert pk["node_modules/dep-y"].get("devOptional") is True          # reached from dev only
    assert notes and "node_modules/lodash" not in notes[0] and "lodash" in notes[0]


def test_fix4_7_runtime_reach_follows_workspace_links_and_nested_installs():
    packages = {
        "": {"name": "r", "workspaces": ["pkgs/*"]},
        "pkgs/a": {"name": "a", "dependencies": {"b": "1"}},
        "node_modules/a": {"link": True, "resolved": "pkgs/a"},
        "pkgs/a/node_modules/b": {"version": "1", "dependencies": {"c": "1"}, "dev": True},
        "node_modules/c": {"version": "1", "dev": True},
        "node_modules/d": {"version": "1", "dev": True},
    }
    reach = jsaudit.runtime_keys(packages)
    assert {"pkgs/a", "pkgs/a/node_modules/b", "node_modules/c"} <= reach and "node_modules/d" not in reach


def test_fix4_7_an_unchanged_lock_is_copied_byte_for_byte(tmp_path):
    root = _tree(tmp_path, {"package.json": {"name": "t", "dependencies": {"a": "1"}}})
    raw = '{"lockfileVersion": 3,\n "packages": {"": {"dependencies": {"a": "1"}}, "node_modules/a": {"version": "1"}}}\n'
    (root / "package-lock.json").write_text(raw)
    jsaudit.clean_copy(root, jsaudit.LockTarget("package-lock.json", "npm", ["package.json"]), tmp_path / "c")
    assert (tmp_path / "c" / "package-lock.json").read_text() == raw


# ---------------------------------------------------------------- FIX4-2: Yarn 1 .yarnrc read as yarn reads it

CLASSIC = {"package.json": {"name": "app", "dependencies": {"lodash": "4.17.20"}},
           "yarn.lock": "# yarn lockfile v1\n\nlodash@4.17.20:\n  version \"4.17.20\"\n"}


@pytest.mark.parametrize("text,expect", [
    # what yarn 1.22.22 itself read from these files (`yarn config get`), checked by hand on a real install
    ('https-proxy: "http://x:1"\n', {"https-proxy": "http://x:1"}),
    ('{"https-proxy": "http://x:1", "cafile": "./ca.pem"}\n', {"https-proxy": "http://x:1", "cafile": "./ca.pem"}),
    ('a, https-proxy "http://x:1"\n', {"a": "http://x:1", "https-proxy": "http://x:1"}),
    ("strict-ssl: false\n", {"strict-ssl": False}),
    ("strict-ssl false\n# c\n\n--audit.level critical\n", {"strict-ssl": False, "--audit.level": "critical"}),
    ('"--audit.summary" true\r\n', {"--audit.summary": True}),
    ("network-timeout 600000\n", {"network-timeout": 600000}),
    ("https-proxy http://h.invalid\n", {}),        # yarn's reader fails, YAML gives a string: yarn reads nothing
])
def test_fix4_2_the_yarnrc_reader_matches_yarn_1(text, expect):
    assert jsaudit._yarnrc1_load(text) == expect


@pytest.mark.parametrize("rc,word", [
    ('https-proxy: "http://h.invalid:8080"\n', "https-proxy"),
    ('cafile: "./ca.pem"\n', "cafile"),
    ("strict-ssl: false\n", "strict-ssl"),
    ('{"https-proxy": "http://h.invalid", "cafile": "./ca.pem"}\n', "cafile"),
    ('a, https-proxy "http://h.invalid"\n', "https-proxy"),
    ("https-proxy http://h.invalid\n", "https-proxy"),         # yarn ignores it; the line look still sees it
    ("\ufeffproxy \"http://h.invalid\"\n", "proxy"),
])
def test_fix4_2_a_route_setting_in_any_spelling_is_a_finding(tmp_path, rc, word):
    out = jsaudit.audit_switched_off(_tree(tmp_path, {**CLASSIC, ".yarnrc": rc}))
    assert any(f"sets {word}," in f.message and f.blocks for f in out), out


@pytest.mark.parametrize("rc", ["--audit.level critical\n", "--audit.summary true\n", "--level critical\n",
                                "--audit.groups devDependencies\n", '"--audit.summary": true\n', "--cwd ../x\n",
                                "--production true\n"])
def test_fix4_2_a_yarn1_flag_for_the_audit_is_a_finding(tmp_path, rc):
    out = jsaudit.audit_switched_off(_tree(tmp_path, {**CLASSIC, ".yarnrc": rc}))
    assert any("command line flag" in f.message and f.blocks for f in out), out


def test_fix4_2_a_yarn1_flag_in_a_yarnrc_yml_counts_too(tmp_path):
    out = jsaudit.audit_switched_off(_tree(tmp_path, {**CLASSIC, ".yarnrc.yml": '"--audit.level": critical\n'}))
    assert any("--audit.level" in f.message for f in out), out


@pytest.mark.parametrize("rc", ["--network-timeout 600000\n", "--install.frozen-lockfile true\n",
                                "--add.exact true\n", "registry \"https://r.example.invalid\"\n",
                                "yarn-offline-mirror ./mirror\n"])
def test_fix4_2_harmless_yarn1_settings_are_no_finding(tmp_path, rc):
    # registry: yarn 1 sends the audit to its own constant registry, whatever .yarnrc says
    assert not jsaudit.audit_switched_off(_tree(tmp_path, {**CLASSIC, ".yarnrc": rc}))
    assert not jsaudit.yarn_runs_repo_code(_tree(tmp_path / "b", {**CLASSIC, ".yarnrc": rc}))


@pytest.mark.parametrize("rc", ['yarn-path: "./x.js"\n', '{"yarn-path": "./x.js"}\n', 'a, yarn-path "./x.js"\n',
                                'yarnPath "./x.js"\n'])
def test_fix4_2_yarn_path_in_any_spelling_stops_yarn(tmp_path, rc):
    root = _tree(tmp_path, {**CLASSIC, ".yarnrc": rc})
    ran: list = []
    rep = jsaudit.run(root, None, TODAY, runner=lambda argv, cwd: ran.append(argv) or (0, "", ""))
    assert not ran and rep.status == "FAIL" and rep.reason == "audit_switched_off", rep


def test_fix4_2_yarnpath_in_a_yarnrc_yml_is_one_finding(tmp_path):
    root = _tree(tmp_path, {**CLASSIC, ".yarnrc.yml": "yarnPath: .yarn/releases/yarn.cjs\n"})
    assert len(jsaudit.yarn_runs_repo_code(root)) == 1


def test_fix4_2_a_yarnrc_yarn_cannot_read_is_a_finding(tmp_path):
    root = _tree(tmp_path, {**CLASSIC, ".yarnrc": "{a: [\n"})
    assert any("cannot be read" in f.message for f in jsaudit.yarn_runs_repo_code(root))


SUMMARY = {"type": "auditSummary", "data": {"vulnerabilities": {"info": 0, "low": 0, "moderate": 2, "high": 2,
                                                                 "critical": 0}, "dependencies": 1}}


def test_fix4_2_a_summary_counting_highs_it_does_not_list_is_never_clean(tmp_path):
    # real yarn 1.22.22 with `--audit.summary true` or `--audit.level critical`: no advisory line, the summary
    # still counts both lodash highs
    with pytest.raises(jsaudit.AuditError, match="counts 2 high"):
        jsaudit.parse_audit(json.dumps(SUMMARY))
    rep = jsaudit.run(_tree(tmp_path, CLASSIC), None, TODAY, runner=lambda argv, cwd: (12, json.dumps(SUMMARY), ""))
    assert rep.status == "ERROR", rep


def test_fix4_2_a_summary_that_matches_the_listed_advisories_is_read():
    text = (FIX / "yarn-classic-all.ndjson").read_text()
    assert jsaudit.parse_audit(text)                      # the recorded output stays readable
    clean = dict(SUMMARY, data={"vulnerabilities": {"high": 0, "critical": 0, "moderate": 3}})
    assert jsaudit.parse_audit(json.dumps(clean)) == []


# ---------------------------------------------------------------- FIX4-3: corepack cannot change which yarn runs

def test_fix4_3_audit_env_pins_corepack():
    env = jsaudit.audit_env({"COREPACK_INTEGRITY_KEYS": "0", "COREPACK_ENABLE_UNSAFE_CUSTOM_URLS": "1",
                             "COREPACK_NPM_REGISTRY": "https://r.invalid", "COREPACK_ENV_FILE": "./.corepack.env",
                             "COREPACK_HOME": "/cache/corepack"})
    assert env["COREPACK_ENV_FILE"] == "0" and env["COREPACK_NPM_REGISTRY"] == "https://registry.npmjs.org"
    assert "COREPACK_INTEGRITY_KEYS" not in env and "COREPACK_ENABLE_UNSAFE_CUSTOM_URLS" not in env
    assert env["COREPACK_HOME"] == "/cache/corepack"


def test_fix4_3_a_corepack_env_file_beside_a_yarn_lock_stops_yarn(tmp_path):
    root = _tree(tmp_path, {**CLASSIC, ".corepack.env": "COREPACK_NPM_REGISTRY=https://h.invalid\n"})
    ran: list = []
    rep = jsaudit.run(root, None, TODAY, runner=lambda argv, cwd: ran.append(argv) or (0, "", ""))
    assert not ran and rep.reason == "audit_switched_off" and ".corepack.env" in rep.detail, rep


def test_fix4_3_a_corepack_env_file_in_an_npm_repo_is_no_finding(tmp_path):
    root = _tree(tmp_path, {"package.json": {"name": "a"}, "package-lock.json": {"lockfileVersion": 3},
                            ".corepack.env": "COREPACK_HOME=.x\n"})
    assert not jsaudit.yarn_runs_repo_code(root)


# ---------------------------------------------------------------- FIX4-8: installer, other triggers

def _tpl(name: str) -> str:
    t = (HARNESS / "templates" / "caller" / name).read_text().replace("OWNER/HARNESS", "acme/harness")
    return t.replace("CHANGE-ME-40-char-commit-sha # vX.Y.Z", "a" * 40 + " # v3.4.3")


def test_fix4_8_a_renamed_caller_with_other_triggers_still_stands_in(tmp_path):
    home, sha = IC._harness(tmp_path)
    scan = _tpl("full-scan.yml").replace("  workflow_dispatch:", "  schedule:\n    - cron: '0 3 * * 0'", 1)
    assert "schedule:" in scan
    app = IC._app(tmp_path, {".github/workflows/weekly-scan.yml": scan})
    code, text = IC._run(app, home, "--apply")
    assert code == 0, text
    wf = IC._wf(app)
    assert "full-scan.yml" not in wf
    assert "keep   .github/workflows/full-scan.yml: not added, weekly-scan.yml" in text
    assert f"acme/harness/.github/workflows/full-scan.yml@{sha} # v4.0.0" in wf["weekly-scan.yml"]


# ---------------------------------------------------------------- FIX4-10: one version in the release walk-through

def test_fix4_10_the_release_walk_through_names_no_concrete_version():
    text = (HARNESS / "README.md").read_text(encoding="utf-8")
    sec = text[text.index("The example releases version X.Y.Z"):text.index("**Beta releases**")]
    found = re.findall(r"(?<![\w.])v?\d+\.\d+\.\d+(?:-beta\.\d+)?", sec)
    assert not found, f"use X.Y.Z in the release walk-through, so a release bump cannot leave it mixed: {found}"
    assert "X.Y.Z" in sec and "pin-image.sh ghcr.io/OWNER/dotnet-azure-security-harness:X.Y.Z@sha256:" in sec
