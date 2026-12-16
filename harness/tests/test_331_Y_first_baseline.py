"""3.3.1 group Y (final review F-04, owner default): with no baseline on the base commit, a pull request
that changes only baseline files (and rollout.yml's baselines: key) is judged against its own
baseline, so the first Checkov or WF-02 baseline can land through a green gate. Any other change keeps
the base-commit rule."""
import argparse
import json

import yaml

from harnesslib import __main__ as M
from test_331_A2_scope import BASE_FILES, _checkov_report, _git, _result, repo  # noqa: F401  (repo is a fixture)

KEY = {"failed_checks": [{"file": "/storage.bicep", "findings": [{"resource": "Microsoft.Storage/storageAccounts.sa",
                                                                   "check_ids": ["CKV_AZURE_190"]}]}]}
BL = ".harness/baselines/checkov.baseline.json"


def _pr07(repo, tmp_path):
    M.cmd_parse_checkov(argparse.Namespace(report=str(_checkov_report(tmp_path)), baseline=str(repo / BL), dir="infra",
                                           base_ref=""))
    r = _result(tmp_path, "PR-07")
    return r.status, r.reason, r.new_findings, r.backlog_findings


def test_the_first_checkov_baseline_alone_is_judged_against_itself(repo, tmp_path):
    repo.change({BL: json.dumps(KEY)})
    assert _pr07(repo, tmp_path) == ("FAIL", "backlog_only", 0, 1)


def test_the_first_baseline_with_a_bicep_change_keeps_the_base_rule(repo, tmp_path):
    repo.change({BL: json.dumps(KEY), "infra/storage.bicep": "resource sa 'x@1' = {}\n"})
    assert _pr07(repo, tmp_path) == ("FAIL", "new_findings", 1, 0)


def test_the_first_baseline_with_any_other_file_keeps_the_base_rule(repo, tmp_path):
    repo.change({BL: json.dumps(KEY), "README.md": "x\n"})
    assert _pr07(repo, tmp_path)[1] == "new_findings"


def test_a_base_with_a_baseline_keeps_the_base_rule(repo, tmp_path, monkeypatch):
    other = {"failed_checks": [{"file": "/old.bicep", "findings": [{"resource": "r", "check_ids": ["CKV_AZURE_1"]}]}]}
    repo.change({BL: json.dumps(other)})
    base = _git(repo, "rev-parse", "HEAD")
    monkeypatch.setenv("HARNESS_BASE_REF", base)
    repo.change({BL: json.dumps({"failed_checks": other["failed_checks"] + KEY["failed_checks"]})})
    assert _pr07(repo, tmp_path)[1] == "new_findings"


def test_rollout_may_change_only_in_its_baselines_key(repo, tmp_path):
    roll = yaml.safe_load(BASE_FILES[".harness/rollout.yml"])
    roll["baselines"]["checkov"]["file"] = ".harness/baselines/first.json"
    repo.change({".harness/rollout.yml": yaml.safe_dump(roll), ".harness/baselines/first.json": json.dumps(KEY)})
    assert _pr07(repo, tmp_path)[1] == "backlog_only"
    assert M._only_baseline_change(repo.base)
    roll["default"] = "block-new"
    repo.change({".harness/rollout.yml": yaml.safe_dump(roll)})
    assert not M._only_baseline_change(repo.base)


def test_the_first_wf02_baseline_alone_is_judged_against_itself(repo, monkeypatch):
    roll = yaml.safe_load(BASE_FILES[".harness/rollout.yml"])
    roll["baselines"]["workflows"] = {"file": ".harness/baselines/workflows.baseline.json", "expires": "2099-01-01", "owner": "x"}
    repo.change({".harness/rollout.yml": yaml.safe_dump(roll),
                 ".harness/baselines/workflows.baseline.json": json.dumps({"findings": ["k1"]})})
    assert M._wf_baseline(repo.base) == {"k1"}
    repo.change({".github/workflows/x.yml": "name: x\n"})
    assert M._wf_baseline(repo.base) == set()


def test_scope_changes_says_the_first_baseline_was_used(repo, capsys):
    repo.change({BL: json.dumps(KEY)})
    M.cmd_scope_changes(argparse.Namespace(base_ref=""))
    out = capsys.readouterr().out
    assert "this run used the pull request's checkov baseline (a first baseline)" in out
    assert "This pull request changes what the gate checks::the dated checkov" not in out


def test_a_baseline_entry_cannot_make_a_bicep_file_a_baseline_file(repo, tmp_path):
    # The pull request names its new Bicep file as a "baseline" and baselines its own Checkov finding.
    roll = yaml.safe_load(BASE_FILES[".harness/rollout.yml"])
    for name in ("semgrep", "made_up"):
        roll["baselines"][name] = {"file": "infra/storage.bicep", "expires": "2099-01-01", "owner": "x"}
    repo.change({".harness/rollout.yml": yaml.safe_dump(roll), "infra/storage.bicep": "resource sa 'x@1' = {}\n",
                 BL: json.dumps(KEY)})
    assert not M._only_baseline_change(repo.base)
    assert _pr07(repo, tmp_path)[1] == "new_findings"


import pytest  # noqa: E402


@pytest.mark.parametrize("f", ["baselines/checkov.json", ".harness/baselines/checkov.txt", ".harness/../infra/x.json"])
def test_a_baseline_file_outside_the_settings_folder_or_not_json_does_not_count(repo, f):
    roll = yaml.safe_load(BASE_FILES[".harness/rollout.yml"])
    roll["baselines"]["checkov"]["file"] = f
    repo.change({".harness/rollout.yml": yaml.safe_dump(roll), f.replace(".harness/../", ""): json.dumps(KEY)})
    assert not M._only_baseline_change(repo.base), f
