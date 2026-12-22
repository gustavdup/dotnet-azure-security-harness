"""4.0.0 FXR2-GS, GATE-5: PR-01-JS never lets yarn run a file from the pull request. Yarn settings that
would (yarn-path, yarnPath, plugins, a packageManager that is not name@version) are a new finding and
yarn is not started; the audit's environment ignores a repo yarn binary and has no job command files;
the steps after the audit run in the clean shell."""
from __future__ import annotations

import json
from datetime import date
from pathlib import Path

import pytest
import yaml

from harnesslib import jsaudit

HARNESS = Path(__file__).resolve().parents[1]
FIX = HARNESS / "github" / "pr-gate" / "PR-01-JS-npm-audit" / "fixtures"
WORKFLOW = HARNESS.parent / ".github" / "workflows" / "pr-gate.yml"
TODAY = date(2026, 12, 22)
APP = {"name": "app", "dependencies": {"synth-parser": "2.0.0"}}
NPM_LOCK = {"name": "app", "lockfileVersion": 3, "requires": True, "packages": {"": {"name": "app"}}}


def tree(root: Path, files: dict) -> Path:
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text if isinstance(text, str) else json.dumps(text))
    return root


def recording(calls: list):
    def run(argv, cwd):
        calls.append((argv[0], Path(cwd)))
        return 0, (FIX / "npm-clean.json").read_text(), ""
    return run


BERRY = {"web/package.json": APP, "web/yarn.lock": "__metadata:\n  version: 8\n"}


@pytest.mark.parametrize("files,word", [
    ({".yarnrc": 'yarn-path "./tools/y.js"\n', "web/package.json": APP, "web/yarn.lock": "# yarn lockfile v1\n"}, "yarn-path"),
    ({**BERRY, ".yarnrc.yml": "yarnPath: tools/y.cjs\n"}, "yarnPath"),
    ({**BERRY, "web/.yarnrc.yml": "plugins:\n  - path: p.cjs\n"}, "plugins"),
    ({**BERRY, "web/package.json": {**APP, "packageManager": "yarn@https://example.invalid/y.tgz"}}, "packageManager"),
    ({**BERRY, "web/package.json": {**APP, "packageManager": "yarn@file:../y.tgz"}}, "packageManager"),
])
def test_yarn_that_would_run_repo_code_is_a_finding_and_yarn_is_not_run(tmp_path, files, word):
    root = tree(tmp_path, {**files, "api/package.json": APP, "api/package-lock.json": NPM_LOCK})
    calls: list = []
    rep = jsaudit.run(root, None, TODAY, runner=recording(calls))
    assert rep.status == "FAIL" and rep.reason == "audit_switched_off"
    assert any(f.kind == "audit-off" and word in f.message and f.blocks for f in rep.findings)
    assert {c[0] for c in calls} == {"npm"}, calls          # npm still audited, yarn never started
    assert rep.audited == ["api/package-lock.json"]
    assert any("not audited" in n for n in rep.notes)


def test_plain_package_manager_version_is_fine(tmp_path):
    root = tree(tmp_path, {**BERRY, "web/package.json": {**APP, "packageManager": "yarn@4.5.0+sha512.0abc"}})
    calls: list = []
    rep = jsaudit.run(root, None, TODAY, runner=recording(calls))
    assert rep.status == "PASS", rep.detail
    assert {c[0] for c in calls} == {"yarn"}


def test_yarnrc_in_an_installed_folder_is_not_read(tmp_path):
    root = tree(tmp_path, {**BERRY, "web/node_modules/x/.yarnrc.yml": "yarnPath: y.cjs\n"})
    assert jsaudit.yarn_runs_repo_code(root) == []


def test_audit_env_ignores_repo_yarn_and_drops_job_command_files():
    env = jsaudit.audit_env({"GITHUB_ENV": "/x/set_env", "GITHUB_PATH": "/x/add_path", "GITHUB_OUTPUT": "/x/out",
                             "GITHUB_STATE": "/x/st", "GITHUB_STEP_SUMMARY": "/x/sum", "HOME": "/h"})
    assert env["YARN_IGNORE_PATH"] == "1"
    for k in ("GITHUB_ENV", "GITHUB_PATH", "GITHUB_OUTPUT", "GITHUB_STATE", "GITHUB_STEP_SUMMARY"):
        assert k not in env
    assert env["HOME"] == "/h"


def test_steps_after_the_audit_run_in_the_clean_shell():
    job = yaml.safe_load(WORKFLOW.read_text())["jobs"]["js-audit"]
    steps = job["steps"]
    names = [s.get("name", "") for s in steps]
    after = steps[next(i for i, n in enumerate(names) if n.startswith("PR-01-JS")) + 1:]
    for s in after:
        if "run" not in s:
            continue           # uses: actions only
        assert s.get("shell", "").startswith("/usr/bin/env -u BASH_ENV"), s.get("name")
        assert "steps.python.outputs.python-path" in s["run"], s.get("name")
