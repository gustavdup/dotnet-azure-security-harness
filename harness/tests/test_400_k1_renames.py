"""4.0.0 K1 (TODO rows 40 and 54, decision D9): two clean-break renames, no aliases.

1. The harness's Azure repo variables are HARNESS_AZURE_CLIENT_ID, HARNESS_AZURE_TENANT_ID and
   HARNESS_AZURE_SUBSCRIPTION_ID (was AZURE_*), so setup never touches a repo's own azure/login names.
2. The repo watch's check id is repo-watch (was advisory-watch); the tool folder keeps its name.

The guard below lists every place the old names may still appear, each with its reason: history,
a note that names the rename, the process environment the Azure SDK reads, the tool's own name, or
a test that proves the old name is left alone. Anything else is a missed rename."""
from __future__ import annotations

import re
import subprocess
from pathlib import Path

import pytest
import yaml

from harnesslib import notify, policy as P, result

HARNESS = Path(__file__).resolve().parents[1]
ROOT = HARNESS.parent
WF = ROOT / ".github" / "workflows"

OLD_VAR = re.compile(r"(?<![A-Z_])AZURE_(CLIENT|TENANT|SUBSCRIPTION)_ID")
OLD_ID = re.compile(r"(?<![/\w])advisory-watch(?![/\w-]|\.xml)")
TOOL_PATH = re.compile(r'"github"\s*/\s*"advisory-watch"')
SCANNED = (".github", ".claude", ".harness", "harness", "README.md", "CLAUDE.md")
HISTORY = {"harness/CHANGELOG.md", "harness/docs/BUILD-NOTES.md", "harness/docs/DECISIONS-3.4.md",
           "harness/docs/DECISIONS-4.0.md"}
SELF = {"harness/tests/test_400_k1_renames.py", "harness/github/advisory-watch/tests/test_400_k1_check_id.py"}
# Generated from files this guard scans (build.py --check and build_dashboard.py keep them equal).
GENERATED = {"harness/setup-guide/index.html"}
# A note that names the rename itself (docs, comments, messages).
RENAME_NOTE = re.compile(r"before 4\.0\.0|was `?advisory-watch|advisory-watch`? to `?repo-watch|advisory-watch`?, now"
                         r"|repo(?:'|&#x27;)s own|never a repo(?:'|&#x27;)s own|own azure/login|Azure SDK names")

# (file, line pattern, reason). Every remaining hit must match one.
ALLOWED_VAR = [
    (".github/workflows/estate-azure.yml", r'echo "AZURE_CLIENT_ID=\$CID"', "process environment for the Azure SDK, not a repo variable"),
    ("harness/lib/harnesslib/__main__.py", r"os\.environ", "process environment for the Azure SDK"),
    ("harness/lib/harnesslib/selfimprove/providers/foundry.py", r"AZURE_ENV = ", "process environment passed to the Foundry CLI"),
    ("harness/azure/lib/github.sh", r"^\s*#", "comment: the repo's own names are never touched"),
    ("harness/azure/setup.sh", r"^\s*#", "comment: the repo's own names are never touched"),
    ("harness/tests/test_340_core_notify.py", r".", "proves a repo's own AZURE_* is never touched"),
    ("harness/tests/test_340_teardown.py", r".", "proves teardown keeps a repo's own AZURE_CLIENT_ID"),
    ("harness/tests/test_final_E_setup.py", r".", "the setup.sh header names the repo's own names"),
    ("harness/tests/test_340_jobs_registry.py", r"monkeypatch|for k in", "process environment cleared for a test"),
    ("harness/tests/test_340_jobs_workflows.py", r"not in runs", "negative: no process login handed to the checks"),
    ("harness/validate/plants/azsetup.py", r".", "plants P-E1 and P-E2: a repo's own AZURE_CLIENT_ID is left alone"),
]
ALLOWED_ID = [
    (".github/workflows/pr-gate.yml", r"--expect advisory-watch", "the vendored tool's test suite name"),
    (".github/workflows/pr-gate.yml", r"ignore-\$suite\.txt|ignore-advisory-watch\.txt", "the vendored tool's test suite name (the --ignore list of its added test files, SEC6-6)"),
    (".github/workflows/pr-gate.yml", r"advisory-watch=harness/github/advisory-watch", "the vendored tool's test suite and folder (the HX-SELFTEST floor)"),
    ("harness/tests/test_400_fxr4_e_selftest_floor.py", r".", "the vendored tool's test suite name"),
    ("harness/tests/test_400_fxr5_g_selftest_added.py", r"advisory-watch=harness/github/advisory-watch", "the vendored tool's test suite and folder (the HX-SELFTEST floor)"),
    ("harness/tests/test_scanners_guards.py", r".", "the vendored tool's test suite name"),
    ("harness/validate/plants/pipeline.py", r"in p\.stdout", "the tool folder in a printed path"),
    ("harness/README.md", r"Vendored `advisory-watch`", "the tool's name"),
    ("harness/docs/TODO.md", r"advisory-watch README", "the tool's README"),
    ("harness/github/advisory-watch/README.md", r"^# advisory-watch$", "the tool's name"),
    ("harness/github/advisory-watch/config.yml", r"^# advisory-watch configuration", "the tool's name"),
    ("harness/github/advisory-watch/advisory_watch/cli.py", r'prog="advisory-watch"|"advisory-watch: ', "the tool's name"),
    ("harness/github/advisory-watch/advisory_watch/runner.py", r"One advisory-watch run|\"advisory-watch: ", "the tool's name"),
    ("harness/lib/harnesslib/notify.py", r"advisory-watch per-feed|advisory-watch one-off", "records the tool writes for both watches"),
    ("harness/lib/harnesslib/estate.py", r"advisory-watch state", "the tool's state file"),
    ("harness/validate/live/drill_judge.py", r"advisory-watch contract", "the tool's payload contract"),
    ("harness/tests/test_340_s6_rename.py", r"OLD = |harness-\(notify", "negative: old workflow keys"),
    ("harness/tests/test_331_R_alert_rules.py", r"not in text", "negative: old workflow keys"),
    ("harness/tests/test_331_l_live.py", r".", "negative: rows with old workflow keys no longer count"),
    ("harness/tests/test_340_steps.py", r"not in text", "negative: old workflow keys"),
    ("harness/tests/test_fix330_F_dashboard_m28.py", r".", "negative: old workflow keys"),
    ("harness/tests/test_final_F_docs.py", r"re\.search", "selects doc lines about the watch"),
]


def _hits(pattern: re.Pattern) -> list[tuple[str, int, str]]:
    out = subprocess.run(["git", "ls-files", "--", *SCANNED], cwd=ROOT, capture_output=True, text=True)
    if out.returncode != 0:
        pytest.skip("not a git checkout")
    hits = []
    for rel in out.stdout.split():
        if rel in HISTORY or rel in SELF or rel in GENERATED:
            continue
        try:
            text = (ROOT / rel).read_text(encoding="utf-8")
        except (UnicodeDecodeError, FileNotFoundError, IsADirectoryError):
            continue
        for n, line in enumerate(text.splitlines(), 1):
            if pattern.search(TOOL_PATH.sub("", line)):
                hits.append((rel, n, line))
    return hits


def _unexplained(pattern, allowed):
    bad = []
    for rel, n, line in _hits(pattern):
        if RENAME_NOTE.search(line):
            continue
        if any(rel == f and re.search(rx, line) for f, rx, _ in allowed):
            continue
        bad.append(f"{rel}:{n}: {line.strip()[:160]}")
    return bad


def test_no_harness_variable_keeps_its_old_azure_name():
    assert _unexplained(OLD_VAR, ALLOWED_VAR) == []


def test_no_check_id_advisory_watch_is_left():
    assert _unexplained(OLD_ID, ALLOWED_ID) == []


def test_every_workflow_reads_only_the_harness_variable_names():
    for wf in WF.glob("*.yml"):
        text = wf.read_text(encoding="utf-8")
        assert not re.search(r"vars\.AZURE_(CLIENT|TENANT|SUBSCRIPTION)_ID", text), wf.name
        for m in re.finditer(r"(client|tenant|subscription)-id: \$\{\{ vars\.(\w+) \}\}", text):
            assert m.group(2).startswith(("HARNESS_", "AZURE_ESTATE_CLIENT_ID")), (wf.name, m.group(0))


def test_setup_writes_and_lists_only_harness_names():
    gh = (HARNESS / "azure" / "lib" / "github.sh").read_text()
    assert "GENERIC_VARS" not in gh
    names = re.search(r'^HARNESS_VARS="([^"]+)"', gh, re.M).group(1).split()
    assert names == ["HARNESS_AZURE_CLIENT_ID", "HARNESS_AZURE_TENANT_ID", "HARNESS_AZURE_SUBSCRIPTION_ID",
                     "AZURE_MONITOR_DCR_ENDPOINT", "AZURE_MONITOR_DCR_ID"]
    for step in ("core.sh", "add-repo.sh", "status.sh", "teardown.sh", "core-reader.sh"):
        text = (HARNESS / "azure" / "steps" / step).read_text()
        assert "GENERIC_VARS" not in text and not re.search(r"variable (set|delete|get) AZURE_(CLIENT|TENANT|SUBSCRIPTION)_ID", text), step


def test_the_check_id_is_repo_watch_everywhere_it_is_registered():
    reg = P.load_registry(HARNESS / "config" / "checks.yml")
    assert reg.find("repo-watch") is not None and reg.find("advisory-" + "watch") is None
    assert reg.workflow_of("repo-watch") == "repo-watch"
    assert result.BASELINE_ALLOWED["repo-watch"] == ("baseline_absorbed",)
    for path in (HARNESS / "config" / "alert-routes.yml", HARNESS / "templates" / "settings" / "alert-routes.yml"):
        assert "repo-watch" in notify.load_routes(path).page_allowed_checks
    wf = (WF / "repo-watch.yml").read_text()
    assert '"$HARNESS_RESULTS_DIR/repo-watch.result"' in wf


def test_an_unknown_id_in_page_allowed_checks_is_a_configuration_error(tmp_path):
    """A product repo's alert-routes.yml still naming the old id: refused loudly, never a silent loss
    of KEV paging."""
    doc = yaml.safe_load((HARNESS / "templates" / "settings" / "alert-routes.yml").read_text())
    doc["github"]["page_allowed_checks"] = ["advisory-" + "watch", "EST-01"]
    p = tmp_path / "alert-routes.yml"
    p.write_text(yaml.safe_dump(doc))
    with pytest.raises(P.PolicyError, match="page_allowed_checks names 'advisory-watch', which is not a check id"):
        notify.load_routes(p)
    doc["github"]["page_allowed_checks"] = "repo-watch"
    p.write_text(yaml.safe_dump(doc))
    with pytest.raises(P.PolicyError, match="must be a list"):
        notify.load_routes(p)
