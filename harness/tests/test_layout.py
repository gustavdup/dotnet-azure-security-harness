"""The layout the workflows and config depend on: paths named there exist, CODEOWNERS patterns
match tracked files (a pattern that matches nothing silently drops a required review), and the
Checkov custom checks are where the workflow and run-local.sh look for them."""
import fnmatch
import json
import re
import subprocess
from pathlib import Path

import yaml

from harnesslib import scanners as S

ROOT = Path(__file__).resolve().parents[2]
PR_GATE = ROOT / ".github" / "workflows" / "pr-gate.yml"
RUN_LOCAL = ROOT / "harness" / "validate" / "run-local.sh"
PATH_RX = re.compile(r"(?<![\w/.$-])((?:harness|\.github)/[\w./-]*[\w])")


def _tracked() -> list[str]:
    out = subprocess.run(["git", "-C", str(ROOT), "ls-files"], capture_output=True, text=True)
    files = out.stdout.split()
    if out.returncode != 0 or not files:  # not a git checkout (a copied tree): walk the folders
        files = [str(p.relative_to(ROOT)) for d in (".github", "harness") for p in (ROOT / d).rglob("*") if p.is_file()]
    return files


def test_paths_named_in_workflows_scripts_and_config_exist():
    sources = [PR_GATE, RUN_LOCAL, *(ROOT / ".github" / "workflows").glob("*.yml"),
               *(ROOT / "harness" / "bin").glob("*.sh"),
               ROOT / "harness" / "azure" / "setup.sh"]
    missing = []
    for src in dict.fromkeys(sources):
        for line in src.read_text(encoding="utf-8").splitlines():
            if line.lstrip().startswith("#"):
                continue
            for p in PATH_RX.findall(line):
                if any(x in p for x in ("harness-out", "harness/azure/setup.env", "main.parameters.json", "harness/SOURCE")):
                    continue
                if not (ROOT / p).exists():
                    missing.append(f"{src.relative_to(ROOT)}: {p}")
    assert not missing, missing


def test_rollout_baselines_and_dependabot_directories_exist():
    rollout = yaml.safe_load((ROOT / "harness/config/rollout.yml").read_text())
    for name, b in rollout["baselines"].items():
        assert (ROOT / b["file"]).is_file(), (name, b["file"])
    dep = yaml.safe_load((ROOT / ".github/dependabot.yml").read_text())
    for u in dep["updates"]:
        for d in u.get("directories") or [u.get("directory")]:
            if d and "*" not in d:
                assert (ROOT / d.lstrip("/")).is_dir(), (u["package-ecosystem"], d)
            elif d:
                assert list(ROOT.glob(d.lstrip("/"))), (u["package-ecosystem"], d)


def _codeowners_matches(pattern: str, files: list[str]) -> bool:
    p = pattern.lstrip("/")
    if p.endswith("/"):
        return any(f.startswith(p) for f in files) if pattern.startswith("/") else any(f"/{p}" in f"/{f}" for f in files)
    if "**" in p:
        rx = re.compile("^" + re.escape(p).replace(r"\*\*/", "(?:.*/)?").replace(r"\*", "[^/]*") + "$")
        return any(rx.match(f) for f in files)
    return any(fnmatch.fnmatchcase(f, p) or f.startswith(p + "/") for f in files)


def test_every_codeowners_pattern_matches_a_tracked_file():
    files = _tracked()
    patterns = [ln.split()[0] for ln in (ROOT / ".github/CODEOWNERS").read_text().splitlines()
                if ln.strip() and not ln.startswith("#")]
    optional = {"/**/assign-roles-*.sh"}  # documented as "if present"
    dead = [p for p in patterns if p not in optional and not _codeowners_matches(p, files)]
    assert not dead, f"CODEOWNERS patterns that match no file: {dead}"


def test_alert_rules_keep_security_owners_after_the_harness_catch_all():
    lines = [ln.split() for ln in (ROOT / ".github/CODEOWNERS").read_text().splitlines() if ln.strip() and not ln.startswith("#")]
    order = [ln[0] for ln in lines]
    assert order.index("/harness/azure/alerts/") > order.index("/harness/")  # later lines win
    owners = dict((ln[0], ln[1:]) for ln in lines)
    assert any("security-owners" in o for o in owners["/harness/azure/alerts/"])
    assert any("security-owners" in o for o in owners["/harness/**/*.baseline.json"])


def test_checkov_custom_checks_are_where_the_workflow_looks():
    wf = PR_GATE.read_text()
    # The scanner container mounts HARNESS_HOME at /harness.
    assert f"CUSTOM: /{S.CHECKOV_CUSTOM_DIR}" in wf and f"CANARY: /{S.CHECKOV_CANARY}" in wf
    assert '-v "$HARNESS_HOME":/harness:ro' in wf
    assert "--external-checks-dir \"$CUSTOM\"" in wf and "harnesslib checkov-canary" in wf
    assert S.CHECKOV_CUSTOM_DIR in RUN_LOCAL.read_text() or "CUSTOM=" + S.CHECKOV_CUSTOM_DIR in RUN_LOCAL.read_text()
    assert S.custom_check_ids(ROOT / S.CHECKOV_CUSTOM_DIR) == ["HX_AZURE_1"]
    assert (ROOT / S.CHECKOV_CANARY).is_file()


def test_checkov_canary_detects_a_wrong_checks_dir(tmp_path):
    custom = ROOT / S.CHECKOV_CUSTOM_DIR
    ok = tmp_path / "ok.json"
    ok.write_text(json.dumps({"results": {"failed_checks": [{"check_id": "CKV_AZURE_35"}, {"check_id": "HX_AZURE_1"}]}}))
    assert S.checkov_canary_problems(ok, custom) == []
    wrong = tmp_path / "wrong.json"  # what Checkov writes when --external-checks-dir is wrong: no error, no HX_
    wrong.write_text(json.dumps([{"results": {"failed_checks": [{"check_id": "CKV_AZURE_35"}]}}]))
    assert "HX_AZURE_1" in S.checkov_canary_problems(wrong, custom)[0]
    assert S.checkov_canary_problems(tmp_path / "missing.json", custom)
    assert S.checkov_canary_problems(ok, tmp_path)  # no custom checks at all


def test_setup_names_the_federated_credential_per_repo_and_environment():
    """3.0.0 named it github-<environment>: a second repo sharing the identity overwrote the first."""
    import re
    import subprocess
    text = (ROOT / "harness" / "azure" / "setup.sh").read_text()
    fn = re.search(r"^fic_name\(\) \{.*?^\}", text, re.M | re.S).group(0)
    out = subprocess.run(["bash", "-c", fn + '\nfic_name "Some-Owner/my.repo" "harness-main"'],
                         capture_output=True, text=True, check=True).stdout
    assert out == "github-Some-Owner-my-repo-harness-main"
    assert '--name "$fic"' in text and '--name "github-$ENVN"' not in text
