"""3.3.0 final fix bucket B: workflow guards, harness pin, local run.

- B-01 (R1-I1): `checks: write`, `statuses: write` or `write-all` at the top of a workflow is WF-01
  (wf-check-write), not only the baselineable WF-02 top-level hygiene finding.
- B-02 (R1-I4): a caller pinned to a harness commit that is not a release is a FAIL row (a red nightly).
- B-03 (R1-I3, P4-E3): run-local.sh builds an app with the analyser canaries, uses the gate's flags,
  never evaluates values from the scanned repo and never reads an earlier run's reports.
- B-04 (R1-M1): the analyser audit fails closed on forms it cannot read.
- B-05 (R1-M4): PR-07-BASICAUTH reads deployment slots.
- B-06 (P4-E4): the actionlint reason in versions.yml.
"""
from __future__ import annotations

import os
import re
import stat
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest
import yaml

from harnesslib import analysers as AN
from harnesslib import guards as G
from harnesslib import versions as V

HARNESS = Path(__file__).resolve().parents[1]
ROOT = HARNESS.parent
RUN_LOCAL = HARNESS / "validate" / "run-local.sh"
PR_GATE = ROOT / ".github" / "workflows" / "pr-gate.yml"
CA = r"^CA(2100|2[0-9]{3}|3\d{3}|53\d\d)$"


# --------------------------------------------------------------------------- B-01

_WF = """name: ci
on: [pull_request]
{top}jobs:
  build:
    runs-on: ubuntu-24.04
    timeout-minutes: 5
{job}    steps:
      - run: echo hi
"""
TOP_WRITE = ["permissions: write-all\n", "permissions:\n  checks: write\n", "permissions:\n  statuses: write\n  contents: read\n"]


def _split(top: str, job: str = "", baseline: set | None = None):
    files = {".github/workflows/ci.yml": _WF.format(top=top, job=job)}
    return G.split_workflow_outcome(G.workflow_hardening(files), baseline)


@pytest.mark.parametrize("top", TOP_WRITE)
def test_top_level_check_write_is_wf01_with_the_hygiene_key_baselined(top):
    # The documented start: `wf-baseline` recorded the old top-level line; the pull request widens it.
    outs = _split(top, baseline={".github/workflows/ci.yml: top-level permissions must be {}"})
    assert outs["WF-01"].status == "FAIL", outs["WF-01"]
    assert any(f.get("rule") == "wf-check-write" for f in outs["WF-01"].findings)
    assert outs["WF-02"].status != "FAIL" or not outs["WF-02"].new_findings   # the hygiene part stays backlog


@pytest.mark.parametrize("top", TOP_WRITE)
def test_top_level_check_write_is_reported_even_when_every_job_overrides_it(top):
    outs = _split(top, job="    permissions:\n      contents: read\n")
    assert [f for f in outs["WF-01"].findings if f.get("rule") == "wf-check-write"]


@pytest.mark.parametrize("top", ["", "permissions:\n  contents: read\n", "permissions: read-all\n", "permissions: {}\n"])
def test_top_level_without_check_write_is_not_wf01(top):
    outs = _split(top)
    assert not any(f.get("rule") == "wf-check-write" for f in outs["WF-01"].findings)


def test_job_permissions_replace_the_top_level_value():
    # Job-level grant under a read top level: still WF-01, once (the job's own value).
    outs = _split("permissions: {}\n", job="    permissions:\n      checks: write\n")
    hits = [f for f in outs["WF-01"].findings if f.get("rule") == "wf-check-write"]
    assert len(hits) == 1 and hits[0]["message"].startswith("build:"), hits


def test_wf_check_write_message_keeps_the_rule_phrase():
    o = G.workflow_hardening({"ci.yml": _WF.format(top=TOP_WRITE[0], job="")})
    phrase = dict((r, p) for r, p in G.WF_RULES)["wf-check-write"]
    assert all(phrase in f["message"] for f in o.findings if f.get("rule") == "wf-check-write")


def test_the_harness_repos_own_workflows_and_caller_templates_hold_no_check_write():
    for folder in (ROOT / ".github" / "workflows", HARNESS / "templates" / "caller"):
        files = {p.name: p.read_text(encoding="utf-8") for p in folder.glob("*.yml")}
        o = G.workflow_hardening(files)
        assert not [f for f in o.findings if f.get("rule") == "wf-check-write"], folder


# --------------------------------------------------------------------------- B-02

SRC, REL, OTHER = "o/dotnet-azure-security-harness", "a" * 40, "b" * 40
_CALL = "jobs:\n  harness:\n    uses: {src}/.github/workflows/{f}.yml@{sha} # {c}\n"


def _tag_lookup(path):
    if path == f"/repos/{SRC}/git/ref/tags/v3.3.0":
        return 200, {"object": {"type": "commit", "sha": REL}}
    return 404, None


def _repo(tmp_path, sha, comment):
    wf = tmp_path / ".github" / "workflows"
    wf.mkdir(parents=True, exist_ok=True)
    (wf / "pr-gate.yml").write_text(_CALL.format(src=SRC, f="pr-gate", sha=sha, c=comment))
    return tmp_path


@pytest.mark.parametrize("sha,comment,note", [
    (OTHER, "v3.3.0", "not the v3.3.0 release commit"),
    (REL, "v9.9.9", "has no tag v9.9.9"),
    (REL, "latest", "without a '# vX.Y.Z' comment"),
])
def test_a_non_release_pin_is_a_fail_row(tmp_path, sha, comment, note):
    rows = V.caller_pin_rows(V.Lookups(_tag_lookup, None, None), _repo(tmp_path, sha, comment), SRC)
    assert len(rows) == 1 and rows[0]["state"] == "FAIL" and note in rows[0]["note"], rows


def test_the_release_commit_gives_no_row_and_a_failed_lookup_is_error(tmp_path):
    repo = _repo(tmp_path, REL, "v3.3.0")
    assert V.caller_pin_rows(V.Lookups(_tag_lookup, None, None), repo, SRC) == []
    err = V.caller_pin_rows(V.Lookups(lambda p: (500, None), None, None), repo, SRC)
    assert [r["state"] for r in err] == ["ERROR"]


def test_hx_versions_counts_a_non_release_pin_as_a_new_finding(tmp_path):
    repo = _repo(tmp_path, OTHER, "v3.3.0")
    (repo / ".github" / "dependabot.yml").write_text((HARNESS / "templates" / "dependabot" / "dependabot.yml").read_text())

    def gh(path):
        return _tag_lookup(path) if "/git/ref/tags/" in path else (200, [])
    o, rep = V.hx_versions(repo, "o/app", V.Lookups(gh, lambda *a, **k: None, None), datetime(2026, 12, 16, tzinfo=timezone.utc),
                           {}, updates_path=HARNESS / "templates" / "settings" / "updates.yml", harness_source=SRC, home=HARNESS)
    assert any(r.get("id") == "harness-pin" and r["state"] == "FAIL" for r in rep.callers), rep.callers
    assert o.status == "FAIL" and o.new_findings >= 1 and "harness_pin_not_release" in o.reason, o


# --------------------------------------------------------------------------- B-03

def _code(text: str) -> str:
    return "\n".join(ln for ln in text.splitlines() if not ln.lstrip().startswith("#"))


def _gate_step(name_part: str) -> str:
    doc = yaml.safe_load(PR_GATE.read_text(encoding="utf-8"))
    for job in doc["jobs"].values():
        for step in job.get("steps") or []:
            if isinstance(step, dict) and name_part in str(step.get("name", "")):
                return step["run"]
    raise AssertionError(f"no pr-gate step named like {name_part!r}")


@pytest.mark.parametrize("step", ["Restore with NuGet Audit", "Build with the security analysers"])
def test_run_local_uses_every_dotnet_flag_of_the_gate(step):
    local = _code(RUN_LOCAL.read_text(encoding="utf-8"))
    flags = set(re.findall(r"(?<!\S)(-p:[A-Za-z]+=[^\s\"\\]*|-noAutoResponse)", _gate_step(step)))
    flags = {f for f in flags if not f.startswith("-p:CustomAfterMicrosoftCommonProps")}
    assert flags, step
    assert not [f for f in flags if f not in local], step


def test_run_local_uses_the_gates_gitleaks_and_semgrep_flags():
    local = _code(RUN_LOCAL.read_text(encoding="utf-8"))
    gl = _gate_step("Gitleaks, new commits")
    for flag in set(re.findall(r"(?<!\S)(--[a-z][a-z-]+)", gl)):
        assert flag in local, flag
    sg = _gate_step("Semgrep")
    for flag in set(re.findall(r"(?<![\w-])(--[a-z][a-z-]+(?: [0-9]+)?)", sg)) - {"--global", "--add"}:
        assert flag in local, flag
    for cfg in re.findall(r"--config ((?:p|/harness)/\S+)", sg):
        assert f"--config {cfg}" in local, cfg
    assert "semgrep-rules)" in local or '/semgrep-rules")' in local     # the settings' own rules folder
    for cmd in ("semgrep-rules", "semgrep-excludes", "semgrep-ignorefile", "iac-scope", "suppression-audit",
                "start PR-02-HX", "--phase restore", "--phase build", "--vulnerable", "package --vulnerable --include-transitive"):
        assert cmd in local, cmd


def test_run_local_mounts_the_canaries_at_their_own_path_and_evaluates_nothing():
    local = _code(RUN_LOCAL.read_text(encoding="utf-8"))
    assert '-v "$TOOLS":"$TOOLS"' in local and "/props" not in local
    assert "pwd -P" in local                              # the props name resolved (real) paths
    assert not re.search(r"\beval\b", local)
    assert re.search(r'rm -rf [^\n]*"\$TOOLS"', local)
    assert local.count("trap ") == 1                      # a second EXIT trap would replace the first


def _stubs(tmp_path: Path, app_env: str, docker_exit: int = 0) -> dict:
    bin_ = tmp_path / "bin"
    bin_.mkdir()
    py = bin_ / "py"
    # A stand-in for Python: image-pins and app-env print their lines, every other command succeeds.
    py.write_text("#!/usr/bin/env bash\n"
                  'case " $* " in\n'
                  '  *" image-pins "*) printf "GITLEAKS_IMAGE=g\\nSEMGREP_IMAGE=s\\nCHECKOV_IMAGE=c\\n" ;;\n'
                  f'  *" app-env "*) cat "{tmp_path}/app-env.txt" ;;\n'
                  '  *" iac-scope "*) echo none ;;\n'
                  '  *" path "*) echo /dev/null ;;\n'
                  '  *" aggregate "*) echo "$*" >> "' + str(tmp_path) + '/calls.txt" ;;\n'
                  '  *) echo "$*" >> "' + str(tmp_path) + '/calls.txt" ;;\n'
                  "esac\n")
    (tmp_path / "app-env.txt").write_text(app_env)
    docker = bin_ / "docker"
    docker.write_text(f"#!/usr/bin/env bash\nexit {docker_exit}\n")
    for f in (py, docker):
        f.chmod(f.stat().st_mode | stat.S_IEXEC)
    return dict(os.environ, PATH=f"{bin_}:{os.environ['PATH']}", PYTHON=str(py), SKIP_DOTNET="1")


def _repo_for_run(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    (repo / "a.txt").write_text("x\n")
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    subprocess.run(["git", "-C", str(repo), "-c", "user.email=x@x", "-c", "user.name=x", "commit", "-qm", "x"], check=True)
    return repo


def test_run_local_never_runs_a_value_from_app_env(tmp_path):
    marker = tmp_path / "marker"
    env = _stubs(tmp_path, f'APP_ROOT=$(touch {marker})\nAPP_INFRA_DIR=x";touch {marker};"\n'
                           f"BASH_ENV={marker}\nAPP_SOLUTION=App.sln\n")
    repo = _repo_for_run(tmp_path)
    p = subprocess.run(["bash", str(RUN_LOCAL), str(repo), str(tmp_path / "out")], env=env, capture_output=True, text=True)
    assert "aggregate" in (tmp_path / "calls.txt").read_text(), p.stdout + p.stderr   # it ran to the end
    assert not marker.exists(), p.stdout + p.stderr


def test_run_local_clears_earlier_reports_and_drops_a_report_when_docker_fails(tmp_path):
    out = tmp_path / "out"
    (out / "tools" / "trx").mkdir(parents=True)
    for stale in ("git.json", "dir.json", "semgrep.json", "checkov.json", "trx/old.trx"):
        (out / "tools" / stale).write_text("{}")
    env = _stubs(tmp_path, "APP_ROOT=.\nAPP_SOLUTION=App.sln\n", docker_exit=1)
    repo = _repo_for_run(tmp_path)
    subprocess.run(["bash", str(RUN_LOCAL), str(repo), str(out)], env=env, capture_output=True, text=True)
    left = sorted(p.relative_to(out / "tools").as_posix() for p in (out / "tools").rglob("*") if p.suffix in (".json", ".trx"))
    assert left == [], left
    assert not (repo / ".semgrepignore").exists()          # the repo is put back as it was


def test_run_local_is_valid_bash():
    assert subprocess.run(["bash", "-n", str(RUN_LOCAL)]).returncode == 0


# --------------------------------------------------------------------------- B-04

@pytest.mark.parametrize("path,text", [
    ("a.cs", '[SuppressMessage(Cat.Sec, Ids.Sql)]\nclass A {}'),
    ("b.cs", '[SuppressMessage("Security", $"CA{2100}")]\nclass A {}'),
    ("c.cs", '[SuppressMessage("Security", "CA" + "2100")]\nclass A {}'),
    ("d.csproj", "<Project><PropertyGroup><Q>CA2100</Q><NoWarn>$(NoWarn);$(Q)</NoWarn></PropertyGroup></Project>"),
    ("e.csproj", "<Project><PropertyGroup><NoWarn>$(NoWarn);CA$(Q)</NoWarn></PropertyGroup></Project>"),
    ("f.csproj", "<Project><PropertyGroup><WarningsNotAsErrors>@(Ids)</WarningsNotAsErrors></PropertyGroup></Project>"),
    ("g.csproj", '<Project><ItemGroup><PackageReference Include="X" NoWarn="$(Q)" /></ItemGroup></Project>'),
])
def test_the_audit_fails_closed_on_what_it_cannot_read(path, text):
    out = AN.silencing_problems({path: text}, CA, [])
    assert len(out) == 1 and "the audit cannot read" in out[0], out


def test_a_nameof_category_no_longer_hides_a_literal_rule_id():
    # R1-M1: the old pattern ended the argument list at nameof's ")" and never saw CA2100.
    out = AN.silencing_problems({"a.cs": '[SuppressMessage(nameof(System.Security), "CA2100:Review")]'}, CA, [])
    assert len(out) == 1 and "CA2100" in out[0] and "suppresses" in out[0], out


@pytest.mark.parametrize("path,text", [
    ("a.cs", '[assembly: SuppressMessage("Style", "IDE0060:x", Justification = "y", Scope = "member", Target = "~M:A.B(System.String)")]'),
    ("b.cs", '[SuppressMessage(category: "Style", checkId: "IDE1006", Justification = nameof(A))]'),
    ("c.cs", '[SuppressMessage("Style", @"IDE0001")]'),
    ("d.csproj", "<Project><PropertyGroup><NoWarn>$(NoWarn);CS1591</NoWarn><WarningsNotAsErrors>$(WarningsNotAsErrors);NU1901</WarningsNotAsErrors></PropertyGroup></Project>"),
])
def test_ordinary_forms_stay_clean(path, text):
    assert AN.silencing_problems({path: text}, CA, []) == []


def test_the_repos_own_csharp_and_msbuild_files_stay_clean():
    files = {}
    for p in ROOT.rglob("*"):
        if p.is_file() and ".git" not in p.parts and AN.wanted(p.name) and not p.name.endswith((".editorconfig", ".globalconfig")):
            if "plants" in p.parts or "fixtures" in p.parts:
                continue
            files[p.relative_to(ROOT).as_posix()] = p.read_text(encoding="utf-8", errors="replace")
    assert not [x for x in AN.silencing_problems(files, CA, []) if "the audit cannot read" in x]


# --------------------------------------------------------------------------- B-05

_SITE = """resource site 'Microsoft.Web/sites@2023-12-01' = {
  name: 'app'
  location: 'x'
}
resource scm 'Microsoft.Web/sites/basicPublishingCredentialsPolicies@2023-12-01' = {
  parent: site
  name: 'scm'
  properties: { allow: false }
}
resource ftp 'Microsoft.Web/sites/basicPublishingCredentialsPolicies@2023-12-01' = {
  parent: site
  name: 'ftp'
  properties: { allow: false }
}
resource slot 'Microsoft.Web/sites/slots@2023-12-01' = {
  parent: site
  name: 'staging'
  location: 'x'
}
"""
_SLOT_POLICY = """resource slot{n} 'Microsoft.Web/sites/slots/basicPublishingCredentialsPolicies@2023-12-01' = {{
  parent: slot
  name: '{n}'
  properties: {{ allow: {allow} }}
}}
"""


def test_a_slot_with_no_policies_fails():
    o = G.bicep_basic_auth({"infra/main.bicep": _SITE})
    assert o.status == "FAIL" and "slot" in o.detail, o


def test_a_slot_that_allows_basic_auth_fails():
    text = _SITE + _SLOT_POLICY.format(n="scm", allow="true") + _SLOT_POLICY.format(n="ftp", allow="false")
    o = G.bicep_basic_auth({"infra/main.bicep": text})
    assert o.status == "FAIL", o


def test_a_slot_with_both_policies_off_passes():
    text = _SITE + _SLOT_POLICY.format(n="scm", allow="false") + _SLOT_POLICY.format(n="ftp", allow="false")
    o = G.bicep_basic_auth({"infra/main.bicep": text})
    assert o.status == "PASS" and o.total == 4, o


def test_a_slot_nested_in_the_site_body_is_never_read_as_covered():
    # Only the nested slot has policies: they must not be credited to the site, and the slot itself
    # is not parsed, so the result is never PASS.
    text = """resource site 'Microsoft.Web/sites@2023-12-01' = {
  name: 'app'
  resource slot 'slots@2023-12-01' = {
    name: 'staging'
    resource scm 'basicPublishingCredentialsPolicies@2023-12-01' = {
      name: 'scm'
      properties: { allow: false }
    }
    resource ftp 'basicPublishingCredentialsPolicies@2023-12-01' = {
      name: 'ftp'
      properties: { allow: false }
    }
  }
}
"""
    o = G.bicep_basic_auth({"infra/main.bicep": text})
    assert o.status in ("FAIL", "ERROR"), o


# --------------------------------------------------------------------------- B-06

def test_versions_yml_does_not_say_no_workflow_runs_actionlint():
    inv = yaml.safe_load((HARNESS / "versions.yml").read_text(encoding="utf-8"))
    comps = inv["components"] if isinstance(inv, dict) else inv
    reason = next(c for c in comps if c.get("id") == "actionlint")["reason"]
    assert "ACTIONLINT_IMAGE" in PR_GATE.read_text(encoding="utf-8")
    assert "no workflow runs it" not in reason and "HX-ACTIONLINT" in reason
