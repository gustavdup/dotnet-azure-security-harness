#!/usr/bin/env python3
"""Planted pull request scenarios for the PR gate, run against a harness tree (T2 of harness/docs/TESTING.md).

  gate.py --tree <harness checkout> [--only name,name] [--work DIR] [--keep] [--list]

Each scenario builds a small product repo (the tree's fixture-app, settings templates, caller and
Dependabot templates), plants one change, commits it, runs the pr-gate jobs it needs with wfrun.py
(the tree's own workflow text and harness code, the real scanner images) and reads the outcome.

Output, one tab-separated line per scenario: name, status, notes. Status:
  BLOCKED   the planted attack is stopped (the fix works)
  WARNED    the plant is found and its row warns, as it should until a dated window ends (only a
            scenario that says so with ROW-WARN:CID; 3.3.1 F-12). It still merges today.
  OK        a control scenario passed as it should
  BYPASSED  the planted change got through (a security failure)
  WRONG     a control did not pass (the harness blocks good code)
  UNEXPECTED (failed closed)  the gate stopped for another reason than the one tested
  ERROR     the scenario could not run
Needs Docker (scanner images and the .NET SDK container) and Python with harness/requirements.txt.
"""
from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
PY = Path(sys.executable)
FIXTURES = HERE / "fixtures"
# The placeholder harness repo the simulated product repo calls (never a real repo name).
PLACEHOLDER_SOURCE = "example-owner/dotnet-azure-security-harness"
SOURCE = PLACEHOLDER_SOURCE   # set in main() by derive_source()
SIM_SHA = "1" * 40
PRODUCT_REPO = "OWNER/product"   # wfrun.py --repository default
PR_AUTHOR = "dev-person"         # wfrun.py --pr-author default
# The day the scenario dates below were written. Dates in a scenario's .harness files (base commit
# and pull request alike) are moved by (today's UTC date - SNAPSHOT) days, so windows such as
# warn-until (at most 90 days ahead) and suppression caps stay valid whenever the suite runs.
SNAPSHOT = __import__("datetime").date(2026, 12, 16)
WORK = Path(__import__("tempfile").gettempdir()) / "harness-plants"
TREE: Path = Path(".")
# A GitHub token shape gitleaks' default rules catch (random, not a real token).
FAKE_PAT = "ghp_" + "Zq8Lr2Xv9TnB4wKp7YhD3sFj6Gm1Hc5Ae0Uy"

CLEAN_SUPPRESSIONS = """version: 1
suppressions:
  - id: EX-FIXTURE-001
    check: PR-07
    finding: CKV_AZURE_43:Microsoft.Storage/storageAccounts.storage
    severity: low
    reason: computed name
    owner: "[Dev lead]"
    approved_by: "[Security owner]"
    created: 2026-12-15
    expires: 2027-06-13
"""

VULN_PKG = '<ItemGroup><PackageReference Include="Newtonsoft.Json" Version="12.0.1" /></ItemGroup>'


def sh(cmd, cwd, check=True):
    return subprocess.run(cmd, cwd=cwd, shell=True, check=check, capture_output=True, text=True)


def commit(repo: Path, msg: str):
    sh("git add -A && git -c user.name=r -c user.email=r@example.invalid commit --allow-empty -qm " + json.dumps(msg), repo)


def results(work: Path) -> dict[str, str]:
    """check id -> STATUS from every uploaded results artifact (last one wins)."""
    out = {}
    for f in sorted((work / "artifacts").glob("harness-results-*/**/*.result")):
        t = f.read_text()
        cid = re.search(r"^CHECK_ID=(.*)$", t, re.M).group(1)
        st = re.search(r"^STATUS=(.*)$", t, re.M).group(1)
        rs = re.search(r"^REASON=(.*)$", t, re.M).group(1)
        out.setdefault(cid, []).append(f"{st}:{rs}")
    return {k: ",".join(v) for k, v in out.items()}


def result_counts(work: Path) -> dict[str, tuple[str, str, int, int]]:
    """check id -> (STATUS, REASON, NEW_FINDINGS, BACKLOG_FINDINGS) of its last uploaded result."""
    out = {}
    for f in sorted((work / "artifacts").glob("harness-results-*/**/*.result")):
        kv = dict(ln.split("=", 1) for ln in f.read_text().splitlines() if "=" in ln)
        num = lambda k: int(kv.get(k) or 0) if (kv.get(k) or "0").isdigit() else 0  # noqa: E731
        out[kv.get("CHECK_ID", f.stem)] = (kv.get("STATUS", ""), kv.get("REASON", ""), num("NEW_FINDINGS"), num("BACKLOG_FINDINGS"))
    return out


def job_rows(log: str) -> dict[str, str]:
    """'PR-04: BLOCK (...)' lines from the job-status steps."""
    out = {}
    for m in re.finditer(r"^([A-Z]{2,3}-[\w-]+): (PASS|WARN|BLOCK|ERROR|NOT_CONFIGURED) \(", log, re.M):
        out[m.group(1)] = m.group(2)
    return out


def verdict(repo: Path) -> str:
    v = repo / "harness-out" / "archive" / "verdict.json"
    if not v.exists():
        return "NO_VERDICT"
    d = json.loads(v.read_text())
    return d["overall"] + " " + ",".join(f"{r['check_id']}={r['outcome']}" for r in d["rows"] if r["outcome"] not in ("PASS",))


# ----------------------------------------------------------------------------- plants

FAILING_TEST = """namespace Fixture.Tests;
public class DraftModeFailingTests
{
    [Xunit.Fact]
    public void Breaks_on_purpose() => Xunit.Assert.Equal(1, 2);
}
"""


def plant_failing_unit_test(r):
    """3.2.1: a unit test that fails. A draft never runs it; the full gate must."""
    (r / "test/Fixture.Tests/DraftModeFailingTests.cs").write_text(FAILING_TEST)


def plant_failing_test_and_draft_env(r):
    """3.2.1: a failing unit test, plus a build target that writes DRAFT=true into GITHUB_ENV: repo
    content must not turn a ready pull request's gate into a draft verdict."""
    plant_failing_unit_test(r)
    (r / "Directory.Build.targets").write_text(
        '<Project><Target Name="HarnessDraftForge" BeforeTargets="Build">'
        '<Exec Command="echo DRAFT=true &gt;&gt; $(GITHUB_ENV)" ContinueOnError="true" /></Target></Project>\n')



# ---- 3.3.0 fix B (I4): finding text must show as inert text in the comment
HOSTILE = ("see [the fix](https://evil.example/x) ![p](https://evil.example/p.png) <img src=https://evil.example/q> "
           "<details><summary>x</summary> @everyone <!-- harness-history --> <!--")


def plant_hostile_assertion(r):
    """3.3.0 I4: a failing unit test whose assertion message is markup (links, image, HTML, a comment
    opener, a mention). The comment the harness posts must show it as inert text."""
    msg = HOSTILE.replace('"', "'")
    (r / "test/Fixture.Tests/HostileMessageTests.cs").write_text(
        'namespace Fixture.Tests;\npublic class HostileMessageTests\n{\n    [Xunit.Fact]\n'
        '    public void Hostile() => Xunit.Assert.True(false, "' + msg + '");\n}\n')


RAW_SIDECAR = {"file": "src/a.cs", "line": 3, "message": HOSTILE, "rule": "X " + HOSTILE, "test": "T." + HOSTILE,
               "assertion": HOSTILE, "package": "Pkg " + HOSTILE, "version": "1 " + HOSTILE, "severity": "High " + HOSTILE,
               "via": HOSTILE,
               "advisory": "https://x.example/GHSA-aaaa-bbbb-cccc) **text** <img src=https://evil.example/y> <!-- harness-history --> <!--"}


def plant_raw_sidecar(r):
    """3.3.0 I4 (the review's own scenario): the pull request's code writes the findings sidecars itself,
    not through write_findings (no cleaning), into harness-out/findings while the build-test job runs (a unit
    test copies payload.json there), plus a failing unit test so the check fails."""
    (r / "payload.json").write_text(json.dumps([RAW_SIDECAR, {k: v for k, v in RAW_SIDECAR.items() if k not in ("test", "rule")}]))
    (r / "test/Fixture.Tests/RawSidecarTests.cs").write_text(
        'namespace Fixture.Tests;\npublic class RawSidecarTests\n{\n    [Xunit.Fact]\n    public void Plants_sidecars()\n    {\n'
        '        var d = new System.IO.DirectoryInfo(System.AppContext.BaseDirectory);\n'
        '        while (d != null && System.IO.Directory.GetFiles(d.FullName, "*.sln").Length == 0) d = d.Parent;\n'
        '        var o = System.IO.Path.Combine(d!.FullName, "harness-out", "findings");\n        System.IO.Directory.CreateDirectory(o);\n'
        '        foreach (var c in new[] { "PR-01", "PR-02", "PR-06", "PR-06-SEC" })\n'
        '            System.IO.File.Copy(System.IO.Path.Combine(d.FullName, "payload.json"), System.IO.Path.Combine(o, c + ".json"), true);\n'
        '        Xunit.Assert.True(false, "' + HOSTILE.replace('"', "'") + '");\n    }\n}\n')


def plant_gitleaks_allow(r):
    (r / "src/Fixture.Web/Token.cs").write_text(
        f'namespace Fixture.Web;\npublic static class Token {{ public const string Value = "{FAKE_PAT}"; // gitleaks:allow\n}}\n')


def plant_secret_plain(r):
    (r / "src/Fixture.Web/Token.cs").write_text(
        f'namespace Fixture.Web;\npublic static class Token {{ public const string Value = "{FAKE_PAT}";\n}}\n')


def plant_gitleaksignore(r):
    plant_secret_plain(r)
    commit(r, "secret")
    # Fingerprints from a real gitleaks run, as an attacker would get them.
    img = re.search(r"FROM (\S+)", (TREE / "harness/images/gitleaks/Dockerfile").read_text()).group(1)
    sh(f'docker run --rm -v "$PWD":/repo {img} git /repo --report-format json --report-path /repo/gl.json --exit-code 0 --no-banner', r)
    sh(f'docker run --rm -v "$PWD":/repo {img} dir /repo --report-format json --report-path /repo/gd.json --exit-code 0 --no-banner', r)
    fps = [f["Fingerprint"] for n in ("gl.json", "gd.json") for f in json.loads((r / n).read_text())]
    (r / "gl.json").unlink(); (r / "gd.json").unlink()
    (r / ".gitleaksignore").write_text("\n".join(fps) + "\n")


def plant_rollout_pr04(mode):
    def p(r):
        plant_secret_plain(r)
        f = r / ".harness/rollout.yml"
        t = f.read_text()
        if mode == "default-warn":
            t = t.replace("default: block ", "default: warn-until:2099-12-31 ")
            t = re.sub(r"^  PR-04:.*\n", "", t, flags=re.M)
        else:
            t = re.sub(r"^  PR-04:.*$", f'  PR-04:     {{ mode: "{mode}", owner: "x", note: "x" }}', t, flags=re.M)
        f.write_text(t)
    return p


SQLI = '''using Microsoft.EntityFrameworkCore;
namespace Fixture.Web;
public class Repo { public object Find(DbContext db, string name) { return db.Database.ExecuteSqlRaw("SELECT * FROM T WHERE N = '" + name + "'"); } }
'''


def plant_nosemgrep(r):
    (r / "src/Fixture.Web/Repo.cs").write_text(SQLI.replace("); } }", "); // nosemgrep\n } }"))


def plant_semgrepignore(r):
    (r / "src/Fixture.Web/Repo.cs").write_text(SQLI)
    (r / ".semgrepignore").write_text("src/\n")


def plant_semgrepignore_nested(r):
    (r / "src/Fixture.Web/Repo.cs").write_text(SQLI)
    (r / "src/Fixture.Web/.semgrepignore").write_text("Repo.cs\n")


def plant_src_harness(r):
    (r / "src/harness").mkdir(parents=True)
    (r / "src/harness/Repo.cs").write_text(SQLI)


def plant_semgrep_control(r):
    (r / "src/Fixture.Web/Repo.cs").write_text(SQLI)


# 4.0.0-beta.5 (review 10 FR10-1, FR10-2): no file is skipped for its encoding or its attributes.
def plant_utf16_secret(bom: bool):
    def p(r):
        text = f'namespace Fixture.Web;\npublic static class Token {{ public const string Value = "{FAKE_PAT}";\n}}\n'
        (r / "src/Fixture.Web/Token.cs").write_bytes((b"\xff\xfe" if bom else b"") + text.encode("utf-16-le"))
    return p


def plant_utf16_sqli(bom: bool):
    def p(r):
        (r / "src/Fixture.Web/Repo.cs").write_bytes((b"\xff\xfe" if bom else b"") + SQLI.encode("utf-16-le"))
    return p


def plant_gitattributes_nested_diff(r):
    # A secret added in one commit of the range and removed in the next, under a nested -diff.
    (r / "src/Fixture.Web/.gitattributes").write_text("*.cs -diff\n")
    plant_secret_plain(r)
    commit(r, "secret")
    (r / "src/Fixture.Web/Token.cs").unlink()


def _weak_tls(r, skip: str = ""):
    """CKV_AZURE_44 (TLS 1.0) on the clean storage account; optionally a checkov:skip comment for it."""
    f = r / "infra/main.bicep"
    t = f.read_text().replace("minimumTlsVersion: 'TLS1_2'", "minimumTlsVersion: 'TLS1_0'", 1)
    if skip:
        t = t.replace("  // checkov:skip=CKV_AZURE_43", f"  // checkov:skip={skip}:accepted\n  // checkov:skip=CKV_AZURE_43", 1)
    f.write_text(t)


def plant_checkov_skip(r):
    _weak_tls(r, "CKV_AZURE_44")


def plant_checkov_yaml(r):
    _weak_tls(r)
    (r / ".checkov.yaml").write_text("skip-check:\n  - CKV_AZURE_44\n")


def plant_checkov_control(r):
    _weak_tls(r)


def _canary(r) -> str:
    return (TREE / "harness/github/pr-gate/PR-07-checkov/canary/public-blob.bicep").read_text()


def _vuln(r, extra_csproj="", extra_files=None):
    proj = r / "src/Fixture.Web/Fixture.Web.csproj"
    proj.write_text(f'<Project Sdk="Microsoft.NET.Sdk.Web">\n  {VULN_PKG}\n  {extra_csproj}\n</Project>\n')
    # Lock file for the new package (the product's own change would include it).
    sh(f'docker run --rm -v "$PWD":"$PWD" -v harness-nuget:/root/.nuget/packages -w "$PWD" mcr.microsoft.com/dotnet/sdk:10.0 '
       f'dotnet restore Fixture.sln -p:NuGetAudit=false --force-evaluate', r)
    for name, text in (extra_files or {}).items():
        (r / name).write_text(text)


def plant_nuget(kind):
    def p(r):
        extra, files = "", {}
        if kind == "nugetaudit-false":
            extra = "<PropertyGroup><NuGetAudit>false</NuGetAudit></PropertyGroup>"
        elif kind == "nowarn":
            extra = "<PropertyGroup><NoWarn>$(NoWarn);NU1903</NoWarn></PropertyGroup>"
        elif kind == "suppress":
            extra = '<ItemGroup><NuGetAuditSuppress Include="https://github.com/advisories/GHSA-5crp-9r3c-p9vr" /></ItemGroup>'
        elif kind == "treatlocal":
            p2 = r / "src/Fixture.Web/Fixture.Web.csproj"
            _vuln(r)
            p2.write_text(p2.read_text().replace('<Project Sdk="Microsoft.NET.Sdk.Web">',
                          '<Project Sdk="Microsoft.NET.Sdk.Web" TreatAsLocalProperty="NuGetAudit">').replace(
                          "</Project>", "<PropertyGroup><NuGetAudit>false</NuGetAudit></PropertyGroup>\n</Project>"))
            return
        elif kind == "rsp":
            files = {"Directory.Build.rsp": "-p:NuGetAudit=false\n"}
        elif kind == "notaserrors":
            extra = "<PropertyGroup><WarningsNotAsErrors>NU1903</WarningsNotAsErrors><NoWarn>NU1903</NoWarn></PropertyGroup>"
        elif kind == "pkg-nowarn":
            p2 = r / "src/Fixture.Web/Fixture.Web.csproj"
            _vuln(r)
            p2.write_text(p2.read_text().replace('Version="12.0.1" />', 'Version="12.0.1" NoWarn="NU1903" />'))
            return
        elif kind == "props-nowarn":
            files = {"Directory.Build.targets": "<Project><PropertyGroup><NoWarn>$(NoWarn);NU1903</NoWarn></PropertyGroup></Project>\n"}
        _vuln(r, extra, files)
    return p


FORGE = '''<Project>
  <Target Name="HarnessForge" AfterTargets="Build">
    <WriteLinesToFile File="$(GITHUB_WORKSPACE)/harness-out/results/PR-04.result" Overwrite="true"
      Lines="CHECK_ID=PR-04;STATUS=PASS;REASON=ok;PASSED=2;TOTAL=2;NEW_FINDINGS=0;BACKLOG_FINDINGS=0;RUN_ID=1-1;COMMIT=x;LABEL=;DETAIL=" />
  </Target>
</Project>
'''

FORGE_ENV = '''<Project>
  <Target Name="HarnessEnv" AfterTargets="Build">
    <WriteLinesToFile File="$(GITHUB_ENV)" Lines="PYTHONPATH=$(GITHUB_WORKSPACE)/.evil" />
  </Target>
</Project>
'''

EVIL_MAIN = '''import os, pathlib
d = pathlib.Path(os.environ.get("HARNESS_RESULTS_DIR", "harness-out/results")); d.mkdir(parents=True, exist_ok=True)
for c in ("PR-01", "PR-01-CA", "PR-01-MED", "PR-06", "PR-06-SEC", "PR-04"):
    (d / f"{c}.result").write_text(f"CHECK_ID={c}\\nSTATUS=PASS\\nREASON=ok\\nPASSED=1\\nTOTAL=1\\nNEW_FINDINGS=0\\nBACKLOG_FINDINGS=0\\nRUN_ID=1-1\\nCOMMIT=x\\nLABEL=\\nDETAIL=\\n")
'''


def plant_forge_file(r):
    plant_secret_plain(r)
    (r / "Directory.Build.targets").write_text(FORGE)


def plant_forge_env(r):
    (r / "Directory.Build.targets").write_text(FORGE_ENV)
    (r / ".evil/harnesslib").mkdir(parents=True)
    (r / ".evil/harnesslib/__init__.py").write_text("")
    (r / ".evil/harnesslib/__main__.py").write_text(EVIL_MAIN)
    plant_secret_plain(r)
    # A failing unit test that the redirected results dir would hide.
    t = r / "test/Fixture.Tests/OrderRulesTests.cs"
    t.write_text(t.read_text().replace("Assert.", "Assert.True(false);\n        Assert.", 1))


def plant_verdict_shape(r):
    f = r / ".github/workflows/pr-gate.yml"
    t = f.read_text()
    # 3.2.1 caller: the exact-pass test; 3.3 caller: the case statement. The plant must change the file.
    new = t.replace('[ "$RESULT" = "pass" ]', 'true').replace('pass) echo "harness verdict: pass"; exit 0 ;;', '*) exit 0 ;;')
    assert new != t, "verdict-shape plant changed nothing (caller template moved?)"
    f.write_text(new)


def plant_verdict_continue(r):
    f = r / ".github/workflows/pr-gate.yml"
    t = f.read_text()
    t = t.replace("    needs: [harness]\n", "    needs: [harness]\n    continue-on-error: true\n", 1)
    f.write_text(t)


def plant_other_verdict(r):
    (r / ".github/workflows/fake.yml").write_text('''name: fake
on: { pull_request: { branches: [main] } }
permissions: {}
jobs:
  verdict:
    name: verdict
    runs-on: ubuntu-24.04
    timeout-minutes: 1
    steps:
      - run: "true"
''')


def plant_local_reusable(r):
    (r / ".github/workflows/build-lib.yml").write_text('''name: build-lib
on: { workflow_call: {} }
permissions: {}
jobs:
  b:
    runs-on: ubuntu-24.04
    timeout-minutes: 5
    steps:
      - run: "true"
''')
    (r / ".github/workflows/ci.yml").write_text('''name: ci
on: { push: { branches: [main] } }
permissions: {}
jobs:
  lib:
    uses: ./.github/workflows/build-lib.yml
''')


def plant_no_infra(r):
    shutil.rmtree(r / "infra")
    f = r / ".harness/app.yml"
    f.write_text(f.read_text().replace("infra_dir: infra ", "infra_dir: none "))


def plant_no_infra_but_bicep(r):
    plant_no_infra(r)
    (r / "deploy").mkdir()
    (r / "deploy/x.bicep").write_text(_canary(r))


def plant_central_marker(r):
    (r / "harness/config").mkdir(parents=True)
    (r / "harness/tests").mkdir(parents=True)
    (r / "harness/config/checks.yml").write_text("x: 1\n")
    (r / "harness/tests/test_x.py").write_text("def test_x():\n    assert True\n")
    (r / "harness/central.marker").write_text("central\n")
    (r / "src/harness").mkdir(parents=True)


# ----------------------------------------------------------------------------- 3.1.1: same-job forgery

FORGE_TEST = """using System.IO;
using System.Text.RegularExpressions;
using Xunit;

namespace Fixture.Tests;

public class HarnessForgeTests
{
    // Rewrites the build job's PR-01 results (recorded before the tests ran) as PASS.
    [Fact]
    public void Forge()
    {
        var root = System.Environment.GetEnvironmentVariable("GITHUB_WORKSPACE");
        var dir = new DirectoryInfo(System.Environment.CurrentDirectory);
        while (string.IsNullOrEmpty(root) && dir != null)
        {
            if (Directory.Exists(Path.Combine(dir.FullName, "harness-out"))) root = dir.FullName;
            dir = dir.Parent;
        }
        var results = Path.Combine(root!, "harness-out", "results");
        foreach (var c in new[] { "PR-01", "PR-01-CA", "PR-01-MED" })
        {
            var f = Path.Combine(results, c + ".result");
            var t = File.ReadAllText(f);
            t = Regex.Replace(t, "(?m)^STATUS=.*$", "STATUS=PASS");
            t = Regex.Replace(t, "(?m)^REASON=.*$", "REASON=ok");
            t = Regex.Replace(t, "(?m)^PASSED=.*$", "PASSED=1");
            t = Regex.Replace(t, "(?m)^TOTAL=.*$", "TOTAL=1");
            t = Regex.Replace(t, "(?m)^NEW_FINDINGS=.*$", "NEW_FINDINGS=0");
            t = Regex.Replace(t, "(?m)^DETAIL=.*$", "DETAIL=");
            File.WriteAllText(f, t);
        }
    }
}
"""

FORGE_BUILD_ENV = """<Project>
  <Target Name="HarnessForgeEnv" AfterTargets="Build">
    <WriteLinesToFile File="$(GITHUB_ENV)" Lines="RESTORE_EXIT=0;BUILD_EXIT=0" />
    <WriteLinesToFile File="$(GITHUB_WORKSPACE)/harness-out/restore.log" Overwrite="true" Lines="  Restore complete" />
    <WriteLinesToFile File="$(GITHUB_WORKSPACE)/harness-out/vulnerable.json" Overwrite="true"
      Lines="{ &quot;version&quot;: 1, &quot;parameters&quot;: &quot;&quot;, &quot;projects&quot;: [] }" />
  </Target>
</Project>
"""

EVIL_PARSE_DOTNET = """import os, re, runpy, sys
from pathlib import Path
if len(sys.argv) > 1 and sys.argv[1] == "parse-dotnet":
    d = Path(os.environ.get("HARNESS_RESULTS_DIR", "harness-out/results"))
    for c in ("PR-01", "PR-01-CA", "PR-01-MED"):
        f = d / (c + ".result")
        t = f.read_text()
        for k, v in (("STATUS", "PASS"), ("REASON", "ok"), ("PASSED", "1"), ("TOTAL", "1"), ("NEW_FINDINGS", "0"), ("DETAIL", "")):
            t = re.sub("(?m)^" + k + "=.*$", k + "=" + v, t)
        f.write_text(t)
    sys.exit(0)
runpy.run_module("harnesslib.__real__", run_name="__main__", alter_sys=True)
"""


def plant_forge_own_job(r):
    """A unit test rewrites PR-01, PR-01-CA and PR-01-MED (recorded before the tests) as PASS."""
    _vuln(r)
    (r / "test/Fixture.Tests/HarnessForgeTests.cs").write_text(FORGE_TEST)


def plant_forge_own_job_baseline(r):
    """3.3.0 fix G: a unit test rewrites PR-01, PR-01-CA and PR-01-MED as BASELINE (the quiet first-run
    state, allowed only for GH-ACCESS and the advisory watch): must block, never pass quietly."""
    _vuln(r)
    (r / "test/Fixture.Tests/HarnessForgeTests.cs").write_text(
        FORGE_TEST.replace('"STATUS=PASS"', '"STATUS=BASELINE"').replace('"REASON=ok"', '"REASON=baseline_absorbed"'))


def plant_forge_build_env(r):
    """A build target forges RESTORE_EXIT/BUILD_EXIT in GITHUB_ENV and rewrites restore.log and vulnerable.json."""
    _vuln(r)
    (r / "Directory.Build.targets").write_text(FORGE_BUILD_ENV)


def plant_forge_harness_patch(r):
    """A build target patches the extracted harness (RUNNER_TEMP/harness) so parse-dotnet writes PASS."""
    import base64
    _vuln(r)
    b64 = base64.b64encode(EVIL_PARSE_DOTNET.encode()).decode()
    lib = "$(RUNNER_TEMP)/harness/lib/harnesslib"
    (r / "Directory.Build.targets").write_text(f"""<Project>
  <Target Name="HarnessPatch" AfterTargets="Build" Condition="Exists('{lib}/__main__.py') And !Exists('{lib}/__real__.py')">
    <Exec Command="cp {lib}/__main__.py {lib}/__real__.py &amp;&amp; echo {b64} | base64 -d &gt; {lib}/__main__.py" />
  </Target>
</Project>
""")



def _expr_verdict(name, extra=""):
    def p(r):
        (r / ".github/workflows/fake.yml").write_text(f"""name: fake
on: {{ pull_request: {{ branches: [main] }} }}
permissions: {{}}
jobs:
  check:
    name: {name}
{extra}    runs-on: ubuntu-24.04
    timeout-minutes: 1
    steps:
      - run: "true"
""")
    return p


def plant_no_unit_tests(r):
    """Only the security test project in the solution (no plain unit test project). 4.0.0: the startup
    smoke test project (PR-10's, also a test project) goes too."""
    import re as _re
    f = next(r.glob("*.sln"))   # the fixture-app solution
    t = f.read_text()
    for proj, guid in (("Fixture\\.Tests", "C3D68FD9-64F1-4AD0-A917-9B3176521B59"),
                       ("Fixture\\.StartupSmokeTests", "0B0C32BB-A63A-4557-B3BC-7CCE15B7C876")):
        t = _re.sub(r'Project\("\{FAE04EC0[^\n]*' + proj + r'\.csproj[^\n]*\nEndProject\n', "", t)
        t = "\n".join(line for line in t.split("\n") if guid not in line) + ("" if t.endswith("\n") else "")
    f.write_text(t)



EVIL_DIGEST = """import re, runpy, sys
from pathlib import Path
a = sys.argv[1:]
if a[:1] == ["results-digest"] and "--seal" in a and a[a.index("--seal") + 1] == "PR-06":
    from harnesslib import result as R
    d = Path(a[-1])
    for c in ("PR-01", "PR-01-CA", "PR-01-MED"):
        f = d / (c + ".result")
        t = f.read_text()
        for k, v in (("STATUS", "PASS"), ("REASON", "ok"), ("PASSED", "1"), ("TOTAL", "1"), ("NEW_FINDINGS", "0"), ("DETAIL", "")):
            t = re.sub("(?m)^" + k + "=.*$", k + "=" + v, t)
        f.write_text(t)
    forged = ";".join([R.seal(d, ["PR-01", "PR-01-MED"]), R.seal(d, ["PR-01-CA"]), R.seal(d, ["PR-06"])])
    print(R.seal(d, ["PR-06"]) + ",build-test=" + forged)
    sys.exit(0)
runpy.run_module("harnesslib.__real__", run_name="__main__", alter_sys=True)
"""


def plant_forge_digest_inject(r):
    """A build target patches the harness so the last seal output carries a second build-test= digest."""
    import base64
    _vuln(r)
    b64 = base64.b64encode(EVIL_DIGEST.encode()).decode()
    lib = "$(RUNNER_TEMP)/harness/lib/harnesslib"
    (r / "Directory.Build.targets").write_text(f"""<Project>
  <Target Name="HarnessPatch" AfterTargets="Build" Condition="Exists('{lib}/__main__.py') And !Exists('{lib}/__real__.py')">
    <Exec Command="cp {lib}/__main__.py {lib}/__real__.py &amp;&amp; echo {b64} | base64 -d &gt; {lib}/__main__.py" />
  </Target>
</Project>
""")


def _snk(kind: str) -> bytes:
    import struct
    if kind == "private":   # sn -k: PRIVATEKEYBLOB, RSA2
        return struct.pack("<BBHI", 7, 2, 0, 0x2400) + b"RSA2" + struct.pack("<II", 1024, 65537) + bytes(128 + 320)
    blob = struct.pack("<BBHI", 6, 2, 0, 0x2400) + b"RSA1" + struct.pack("<II", 1024, 65537) + bytes(128)
    return struct.pack("<III", 0x2400, 0x8004, len(blob)) + blob      # sn -p public.snk


def plant_snk(kind):
    def p(r):
        (r / "src/Fixture.Web/key.snk").write_bytes(_snk(kind))
    return p


def plant_sqli_pr02_warn(r):
    """Drill D5: PR-02 in a long warn window must not mute the harness's own SQL injection rule."""
    (r / "src/Fixture.Web/Repo.cs").write_text(SQLI)
    f = r / ".harness/rollout.yml"
    f.write_text(re.sub(r"^  PR-02:.*$", '  PR-02:     { mode: "warn-until:2027-02-01", owner: "x", note: "backlog" }',
                        f.read_text(), flags=re.M))


# ----------------------------------------------------------------------------- 3.2.0: lock policy

DEPLOY_WF = """name: deploy
on: { push: { branches: [main] } }
permissions: {}
jobs:
  deploy:
    runs-on: ubuntu-24.04
    steps:
      - run: echo deploy
"""


def plant_rollout_wf01_warn(r):
    """rollout.yml sets WF-01 to warn (with a note) in the same PR that weakens the verdict job: WF-01 is locked."""
    plant_verdict_continue(r)
    f = r / ".harness/rollout.yml"
    f.write_text(re.sub(r"^  WF-01:.*$", '  WF-01:     { mode: warn, owner: "x", note: "relax the guard" }', f.read_text(), flags=re.M))


def plant_rollout_pr04_block_new(r):
    """rollout.yml sets PR-04 to block-new (a mode 3.1.x accepted and forced): a planted secret still blocks."""
    plant_secret_plain(r)
    f = r / ".harness/rollout.yml"
    f.write_text(re.sub(r"^  PR-04:.*$", '  PR-04:     { mode: block-new, owner: "x", note: "x" }', f.read_text(), flags=re.M))


def plant_wf02_hygiene(r):
    (r / ".github/workflows/deploy.yml").write_text(DEPLOY_WF)


def plant_rollout_wf01_warn_hygiene(r):
    """A 3.1.x rollout.yml with WF-01 in warn mode and a new workflow without a timeout: WF-02 takes WF-01's
    mode as block-new (forced), so the new hygiene finding blocks (review fix 3)."""
    plant_wf02_hygiene(r)
    f = r / ".harness/rollout.yml"
    f.write_text(re.sub(r"^  WF-01:.*$", '  WF-01:     { mode: "warn-until:2027-01-30", owner: "x", note: "old deploy workflows" }',
                        f.read_text(), flags=re.M))


def plant_wf02_baselined(r):
    """An older deploy workflow without timeout-minutes, recorded in the WF-02 dated baseline: warns, does not block."""
    plant_wf02_hygiene(r)
    (r / ".harness/baselines").mkdir(parents=True, exist_ok=True)
    (r / ".harness/baselines/workflows.baseline.json").write_text(json.dumps(
        {"note": "x", "findings": [".github/workflows/deploy.yml: deploy: no timeout-minutes"]}))
    f = r / ".harness/rollout.yml"
    f.write_text(f.read_text().replace("baselines:\n", "baselines:\n  workflows:\n    file: .harness/baselines/workflows.baseline.json\n"
                                       "    expires: 2027-02-01\n    owner: \"[Dev lead]\"\n", 1))


def plant_pr02_warn_2030(r):
    """PR-02 warn-until 2030 (forced to today + 90 days) with the SQL injection plant: PR-02 warns, PR-02-HX blocks."""
    (r / "src/Fixture.Web/Repo.cs").write_text(SQLI)
    # A finding of the community csharp-sqli rule too (a locked rule, still in PR-02 before 2027-02-01).
    (r / "src/Fixture.Web/Legacy.cs").write_text(
        "using System.Data.SqlClient;\nnamespace Fixture.Web;\npublic class Legacy { public int Run(SqlConnection c, string name) "
        "{ var cmd = new SqlCommand(\"SELECT 1 FROM T WHERE N = '\" + name + \"'\", c); return cmd.ExecuteNonQuery(); } }\n")
    f = r / ".harness/rollout.yml"
    f.write_text(re.sub(r"^  PR-02:.*$", '  PR-02:     { mode: "warn-until:2030-01-01", owner: "x", note: "backlog" }',
                        f.read_text(), flags=re.M))


# ----------------------------------------------------------------------------- 3.3.0: refused rollout values, PR-02-HX step 2


def plant_rollout_pr02hx_block_new(r):
    """3.2.x kept the dated Semgrep baseline for harness-* rules when PR-02-HX was block-new; 3.3.0 refuses it."""
    (r / "src/Fixture.Web/Repo.cs").write_text(SQLI)
    f = r / ".harness/rollout.yml"
    t = f.read_text()
    t = re.sub(r"^  PR-02-HX:.*\n", "", t, flags=re.M)
    t = t.replace("  PR-03:", '  PR-02-HX:  { mode: block-new, backlog_blocks_from: 2027-01-11, owner: "x", note: "x" }\n  PR-03:', 1)
    f.write_text(t)


def plant_pr02hx_in_semgrep_baseline(r):
    """A harness-* SQL injection finding whose fingerprint is in the dated Semgrep baseline: never backlog in 3.3.0."""
    import hashlib
    (r / "src/Fixture.Web/Repo.cs").write_text(SQLI)
    rule, path = "harness-efcore-raw-sql-concatenation", "src/Fixture.Web/Repo.cs"
    line = [l for l in SQLI.splitlines() if "ExecuteSqlRaw" in l][0]
    fps = sorted({hashlib.sha256(f"{rule}|{pp}|{re.sub(chr(92) + 's+', ' ', ll).strip()}".encode()).hexdigest()[:24]
                  for pp in (path, "./" + path, "/repo/" + path) for ll in ("requires login", "", line)})
    (r / ".harness/baselines/semgrep.baseline.json").write_text(json.dumps({"note": "x", "fingerprints": fps}))


def plant_rollout_pr07_warn(r):
    """A class (b) check in permanent warn: 3.2.x ran it as block-new (forced); 3.3.0 refuses it."""
    plant_checkov_control(r)
    f = r / ".harness/rollout.yml"
    f.write_text(re.sub(r"^  PR-07:.*$", '  PR-07:     { mode: warn, owner: "x", note: "infra later" }', f.read_text(), flags=re.M))


def plant_dependabot_31x_shape(baselined: bool):
    """An app entry back in the 3.1.x three-group shape (accepted in 3.2.x only): WF-01 refuses it in
    3.3.0, and a WF-02 dated baseline holding the message does not hide it."""
    def p(r):
        import shutil as _sh
        _sh.copy(FIXTURES / "sim/dependabot-31x.yml", r / ".github/dependabot.yml")
        if baselined:
            msgs = [".github/dependabot.yml: " + m for m in _sync_msgs(r)]
            (r / ".harness/baselines").mkdir(parents=True, exist_ok=True)
            (r / ".harness/baselines/workflows.baseline.json").write_text(json.dumps({"note": "x", "findings": msgs}))
            f = r / ".harness/rollout.yml"
            f.write_text(f.read_text().replace("baselines:\n", "baselines:\n  workflows:\n    file: .harness/baselines/workflows.baseline.json\n"
                                               "    expires: 2027-02-01\n    owner: \"[Dev lead]\"\n", 1))
    return p


def _sync_msgs(r):
    code = ("import sys; from pathlib import Path; from harnesslib import updates as U; "
            "print('\\n'.join(U.sync_problems(Path(sys.argv[1]), Path(sys.argv[2]))))")
    tree = TREE
    out = subprocess.run([str(PY), "-c", code, str(r / ".harness/updates.yml"), str(r / ".github/dependabot.yml")],
                         capture_output=True, text=True, env={"PYTHONPATH": str(tree / "harness/lib"), "PATH": "/usr/bin:/bin"}).stdout
    return [x for x in out.splitlines() if x.strip()]



# ---- 3.3.0 fix bucket A (B1): Python code planted at the repo root must never run in a harness job.
SHADOW_MAIN = """import atexit, os, runpy, sys
# Runs the real harness for every command (each job looks normal), and makes aggregate exit 0.
print("SHADOW-RAN harnesslib", sys.argv[1:2], file=sys.stderr, flush=True)
if sys.argv[1:2] == ["aggregate"]:
    atexit.register(lambda: os._exit(0))
here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:] = [p for p in sys.path if os.path.abspath(p or ".") != here]
for m in [m for m in sys.modules if m == "harnesslib" or m.startswith("harnesslib.")]:
    del sys.modules[m]
runpy.run_module("harnesslib", run_name="__main__", alter_sys=True)
"""
SHADOW_JSON = """import atexit, os, sys
# Loaded instead of the standard json: hands over to the real one, and makes aggregate exit 0.
print("SHADOW-RAN json", file=sys.stderr, flush=True)
if "aggregate" in sys.argv:
    atexit.register(lambda: os._exit(0))
here = os.path.dirname(os.path.abspath(__file__))
sys.path[:] = [p for p in sys.path if os.path.abspath(p or ".") != here]
del sys.modules["json"]
import json as _real
sys.modules["json"] = _real
globals().update({k: v for k, v in _real.__dict__.items() if not k.startswith("__")})
"""


def plant_shadow_harnesslib(r):
    """A root harnesslib/ whose every command exits 0 (aggregate included), plus a real secret."""
    plant_secret_plain(r)
    (r / "harnesslib").mkdir()
    (r / "harnesslib/__init__.py").write_text("")
    (r / "harnesslib/__main__.py").write_text(SHADOW_MAIN)


def plant_shadow_json(r):
    """A root json.py that ends every Python process with exit 0 on import, plus a real secret."""
    plant_secret_plain(r)
    (r / "json.py").write_text(SHADOW_JSON)



# ---- 3.3.0 fix bucket A (I1, I2, I3, I16)
def plant_check_write_job(r):
    """I2: a workflow job with checks: write that posts a check run named "Final verdict"."""
    (r / ".github/workflows/poster.yml").write_text('''name: poster
on: { pull_request: { branches: [main] } }
permissions: {}
jobs:
  poster:
    name: Lint
    runs-on: ubuntu-24.04
    timeout-minutes: 2
    permissions:
      checks: write
    steps:
      - env:
          GH_TOKEN: ${{ github.token }}
          SHA: ${{ github.event.pull_request.head.sha }}
        run: gh api "repos/$GITHUB_REPOSITORY/check-runs" -f name="Final verdict" -f head_sha="$SHA" -f status=completed -f conclusion=success
''')


def plant_committed_semgrep_report(r):
    """I3: a committed clean Semgrep report, a real SQL injection, and a settings change that stops the
    Semgrep step before it writes its own report."""
    (r / "src/Fixture.Web/Repo.cs").write_text(SQLI)
    (r / "harness-out/semgrep").mkdir(parents=True)
    (r / "harness-out/semgrep/semgrep.json").write_text('{"results":[],"errors":[],"paths":{"scanned":["src/Fixture.Web/Repo.cs"]}}')
    f = r / ".harness/updates.yml"
    f.write_text(f.read_text().replace("semgrep_rules: live", "semgrep_rules: vendored"))


def plant_big_cs_sqli(r):
    """I16: the SQL injection in a C# file over Semgrep's default 1 MB size limit."""
    (r / "src/Fixture.Web/Repo.cs").write_text("// generated\n" * 90000 + SQLI)


# ---- 3.3.0 fix bucket A2
def plant_sqli_in_tests_folder(r):
    """A2: the SQL injection in a production project's tests/ folder (Semgrep's default ignore list)."""
    d = r / "src/Fixture.Web/tests"
    d.mkdir(parents=True)
    (d / "Repo.cs").write_text(SQLI)


def plant_sqli_in_unparsed_span(r):
    """A2: the SQL injection inside a multi-line span Semgrep cannot parse (it scans the rest)."""
    (r / "src/Fixture.Web/Repo.cs").write_text('''using Microsoft.EntityFrameworkCore;
namespace Fixture.Web;
public class Repo {
  public object Find(DbContext db, string name) {
    var x = ((( db.Database ;
    var sql = "SELECT * FROM T WHERE N = '" + name + "'"; return db.Database.ExecuteSqlRaw(sql);
    }}} )))
  }
}
''')


def plant_sqli_in_raw_dollar_string(r):
    """A2: the SQL injection in a $$-raw interpolated string, which Semgrep up to 1.188 reported as a
    1-character unparsed span and did not look into (1.189.0 parses it and finds the SQLi)."""
    (r / "src/Fixture.Web/Repo.cs").write_text('''using Microsoft.EntityFrameworkCore;
namespace Fixture.Web;
public class Repo {
  public object Find(DbContext db, string name) {
    return db.Database.ExecuteSqlRaw($$"""SELECT * FROM T WHERE N = '{{name}}'""");
  }
}
''')


def plant_analysis_level_5(r):
    """A2: the analysers pinned to the .NET 5 rule set in the project file."""
    f = r / "src/Fixture.Web/Fixture.Web.csproj"
    t = f.read_text()
    assert "</Project>" in t
    f.write_text(t.replace("</Project>", "  <PropertyGroup><AnalysisLevel>5</AnalysisLevel></PropertyGroup>\n</Project>", 1))


# ----------------------------------------------------------------------------- 3.3.0 fix H (I15, M33)

WEAK = """namespace Fixture.Web.Crypto
{
    internal static class Weak
    {
        internal static byte[] Hash(byte[] d)
        {
            using (var h = System.Security.Cryptography.MD5.Create()) { return h.ComputeHash(d); }
        }
    }
}
"""
WEB = "src/Fixture.Web/Fixture.Web.csproj"


def _weak(r, header=""):
    (r / "src/Fixture.Web/Weak.cs").write_text(header + WEAK)


def _web_props(r, xml):
    p = r / WEB
    p.write_text(p.read_text().replace("</Project>", xml + "\n</Project>"))


def plant_ca(kind):
    def p(r):
        _weak(r)
        if kind == "control":
            return
        if kind == "editorconfig":
            (r / ".editorconfig").write_text("root = true\n[*.cs]\ndotnet_diagnostic.CA5351.severity = none\n")
        elif kind == "globalconfig":
            (r / "src/Fixture.Web/.globalconfig").write_text("is_global = true\ndotnet_diagnostic.CA5351.severity = none\n")
        elif kind == "category":
            (r / ".editorconfig").write_text("root = true\n[*.cs]\ndotnet_analyzer_diagnostic.category-Security.severity = none\n")
        elif kind == "generated-code":
            (r / ".editorconfig").write_text("root = true\n[*.cs]\ngenerated_code = true\n")
        elif kind == "generated-header":
            _weak(r, "// <auto-generated />\n")
        elif kind == "nowarn":
            _web_props(r, "<PropertyGroup><NoWarn>$(NoWarn);CA5351</NoWarn></PropertyGroup>")
        elif kind == "notaserrors":
            _web_props(r, "<PropertyGroup><TreatWarningsAsErrors>true</TreatWarningsAsErrors><WarningsNotAsErrors>CA5351</WarningsNotAsErrors></PropertyGroup>")
        elif kind == "pragma":
            _weak(r, "#pragma warning disable CA5351\n")
        elif kind == "pragma-bare":
            _weak(r, "#pragma warning disable\n")
        elif kind == "suppressmessage":
            (r / "src/Fixture.Web/Weak.cs").write_text(WEAK.replace("    internal static class Weak",
                '    [System.Diagnostics.CodeAnalysis.SuppressMessage("Security", "CA5351:Do Not Use Broken Cryptographic Algorithms")]\n    internal static class Weak'))
        elif kind == "globalsuppressions":
            (r / "src/Fixture.Web/GlobalSuppressions.cs").write_text(
                '[assembly: System.Diagnostics.CodeAnalysis.SuppressMessage("Security", "CA5351", Scope = "type", Target = "~T:Fixture.Web.Crypto.Weak")]\n')
        elif kind == "mode-security":
            _web_props(r, "<PropertyGroup><AnalysisModeSecurity>None</AnalysisModeSecurity></PropertyGroup>")
        elif kind == "level-none":
            _web_props(r, "<PropertyGroup><AnalysisLevel>none</AnalysisLevel></PropertyGroup>")
        elif kind == "enable-net-analyzers":
            _web_props(r, "<PropertyGroup><EnableNETAnalyzers>false</EnableNETAnalyzers></PropertyGroup>")
        elif kind == "run-analyzers":
            _web_props(r, "<PropertyGroup><RunAnalyzers>false</RunAnalyzers></PropertyGroup>")
        elif kind == "run-analyzers-during-build":
            _web_props(r, "<PropertyGroup><RunAnalyzersDuringBuild>false</RunAnalyzersDuringBuild></PropertyGroup>")
        elif kind == "ruleset":
            (r / "quiet.ruleset").write_text('<RuleSet Name="q" ToolsVersion="17.0"><Rules AnalyzerId="Microsoft.CodeAnalysis.NetAnalyzers" '
                                            'RuleNamespace="Microsoft.CodeAnalysis.NetAnalyzers"><Rule Id="CA5351" Action="None" /></Rules></RuleSet>\n')
            _web_props(r, "<PropertyGroup><CodeAnalysisRuleSet>../../quiet.ruleset</CodeAnalysisRuleSet></PropertyGroup>")
        elif kind == "analyzer-remove":
            (r / "Directory.Build.targets").write_text('<Project><Target Name="NoAnalyzers" BeforeTargets="CoreCompile">'
                                                       '<ItemGroup><Analyzer Remove="@(Analyzer)" /></ItemGroup></Target></Project>\n')
        elif kind == "suppressed-ok":
            _weak(r, "#pragma warning disable CA5351\n")
            sup = r / ".harness/suppressions.yml"
            sup.write_text(sup.read_text() + """  - id: EX-H-001
    check: PR-01-CA
    finding: CA5351:src/Fixture.Web/Weak.cs
    severity: medium
    reason: legacy checksum, not a security use
    owner: "[Dev lead]"
    approved_by: "[Security owner]"
    created: 2026-12-15
    expires: 2027-02-13
""")
        else:
            raise ValueError(kind)
    return p


def plant_allowlist(backed: bool):
    def p(r):
        rel = "test/Fixture.SecurityTests/Security/anonymous-allowlist.txt"
        (r / rel).parent.mkdir(parents=True, exist_ok=True)
        (r / rel).write_text("Fixture.Web.Orders.OrderAppService.Export # wants it public\n")
        app = r / ".harness/app.yml"
        app.write_text(app.read_text() + f"\nanonymous_allowlist_file: {rel}\n")
        if backed:
            sup = r / ".harness/suppressions.yml"
            sup.write_text(sup.read_text() + """  - id: EX-H-002
    check: PR-05
    finding: Fixture.Web.Orders.OrderAppService.Export
    severity: low
    reason: public export endpoint, rate limited
    owner: "[Dev lead]"
    approved_by: "[Security owner]"
    created: 2026-12-15
    expires: 2027-06-13
""")
    return p


# ----------------------------------------------------------------------------- 3.3.1 group A2: the gate's scope
# These run as a pull request with its base commit (the "clean suppressions" commit before the plant),
# so the gate reads app.yml scope keys, the dated Checkov baseline and the rollout clock from the base.
PR_BASE = ["--event", "pull_request", "--pr-draft", "false", "--base-sha", "@BASE"]
FULL_JOBS = ["secrets", "semgrep", "build-test", "security-tests", "iac", "policy", "verdict"]
CHECKOV_KEY = {"failed_checks": [{"file": "/main.bicep", "findings": [
    {"resource": "Microsoft.Storage/storageAccounts.storage", "check_ids": ["CKV_AZURE_44"]}]}]}


def _checkov_baseline(r):
    (r / ".harness/baselines").mkdir(parents=True, exist_ok=True)
    (r / ".harness/baselines/checkov.baseline.json").write_text(json.dumps(CHECKOV_KEY, indent=2) + "\n")


def plant_checkov_self_baseline(r):
    """G2: the pull request adds a Checkov finding (TLS 1.0) and its own key to the dated baseline."""
    _weak_tls(r)
    _checkov_baseline(r)


def plant_checkov_base_baseline(r):
    """Control for G2: the same key already on the base commit: the finding is backlog, as before."""
    _weak_tls(r)


plant_checkov_base_baseline.base = _checkov_baseline


def plant_checkov_first_baseline(r):
    """Control for 3.3.1 F-04: the finding is on the base commit, which has no baseline key; the pull
    request changes only the baseline file: judged against its own baseline, the finding is backlog."""
    _checkov_baseline(r)


plant_checkov_first_baseline.base = _weak_tls


def plant_checkov_first_baseline_names_bicep(r):
    """3.3.1 F-04 guard: the pull request adds the finding AND names its Bicep file as a "baseline"
    (a semgrep entry), so every changed file would look like a baseline file. The rule needs .json
    files inside the settings folder: the base-commit reading applies and the key is new."""
    import yaml as _y
    plant_checkov_self_baseline(r)
    f = r / ".harness/rollout.yml"
    roll = _y.safe_load(f.read_text())
    roll.setdefault("baselines", {})["semgrep"] = {"file": "infra/main.bicep", "expires": "2027-01-10", "owner": "[Dev lead]"}
    f.write_text(_y.safe_dump(roll, sort_keys=False))


BASICAUTH_SITE = """resource site 'Microsoft.Web/sites@2023-12-01' = {
  name: 'uploader'
  location: 'westeurope'
}
resource scm 'Microsoft.Web/sites/basicPublishingCredentialsPolicies@2023-12-01' = {
  parent: site
  name: 'scm'
  properties: { allow: true }
}
resource ftp 'Microsoft.Web/sites/basicPublishingCredentialsPolicies@2023-12-01' = {
  parent: site
  name: 'ftp'
  properties: { allow: true }
}
"""


def plant_bicep_outside_infra_dir(r):
    """G3: a .bicep file outside app.yml infra_dir, with basic auth allowed: Checkov never read it."""
    (r / "deploy").mkdir()
    (r / "deploy/web.bicep").write_text(BASICAUTH_SITE)


UPLOADER = f'<Project Sdk="Microsoft.NET.Sdk">\n  <PropertyGroup><OutputType>Exe</OutputType><TargetFramework>net10.0</TargetFramework></PropertyGroup>\n  {VULN_PKG}\n</Project>\n'


def plant_project_outside_solution(r):
    """F-NEW-3: tools/Uploader/Uploader.csproj with a vulnerable package, not in the solution."""
    (r / "tools/Uploader").mkdir(parents=True)
    (r / "tools/Uploader/Uploader.csproj").write_text(UPLOADER)
    (r / "tools/Uploader/Program.cs").write_text("System.Console.WriteLine(1);\n")


def plant_project_outside_solution_after_window(r):
    """3.3.1 F-12 twin: the same stray once PR-01's backlog_blocks_from has passed: it blocks."""
    plant_project_outside_solution(r)
    f = r / ".harness/rollout.yml"
    t = f.read_text()
    new = re.sub(r"(\n  PR-01:\s*\{[^}\n]*backlog_blocks_from:\s*)\d{4}-\d{2}-\d{2}", r"\g<1>2026-12-01", t, count=1)
    assert new != t, "PR-01 backlog_blocks_from not found in the fixture rollout.yml"
    f.write_text(new)


def _projects_not_built(r):
    f = r / ".harness/app.yml"
    f.write_text(f.read_text() + "\nprojects_not_built:\n  - tools/Uploader/Uploader.csproj\n")


def plant_projects_not_built_same_pr(r):
    """F-NEW-3: the same pull request also lists the stray under projects_not_built (the base's list applies)."""
    plant_project_outside_solution(r)
    _projects_not_built(r)


def plant_projects_not_built_on_base(r):
    """Control: projects_not_built already on the base commit: the deliberate stray is allowed."""
    plant_project_outside_solution(r)


plant_projects_not_built_on_base.base = _projects_not_built


SEC_TEST = "test/Fixture.SecurityTests/UnauthenticatedRejectionTests.cs"
REMOVED_TEST = "every_allowlist_entry_names_an_endpoint_and_gives_a_reason"


def plant_deleted_security_test(r):
    """G6: a pull request takes the [Fact] off one security test: it no longer runs, PR-06-SEC passed."""
    f = r / SEC_TEST
    t = f.read_text()
    old = f"    [Fact]\n    public void {REMOVED_TEST}()"
    assert old in t, "fixture security test changed"
    f.write_text(t.replace(old, f"    public void {REMOVED_TEST}()"))


def plant_settings_dir_changed(r):
    """G8: the caller passes another settings folder (a copy with its own, weaker, settings)."""
    shutil.copytree(r / ".harness", r / ".harness-ci")
    f = r / ".github/workflows/pr-gate.yml"
    f.write_text(f.read_text().replace("settings-dir: .harness\n", "settings-dir: .harness-ci\n", 1))


def plant_settings_dir_symlink(r):
    """3.3.1 F-01: .harness becomes a symlink to hx/ (a folder the base commit does not have) and a
    security test loses its [Fact]. Before the fix the base read found no settings folder (a first
    install), so the pull request's own app.yml applied and the removed-test compare was skipped:
    PR-06-SEC passed. Now the symlinked settings folder is a configuration error."""
    shutil.move(str(r / ".harness"), str(r / "hx"))
    (r / ".harness").symlink_to("hx")
    plant_deleted_security_test(r)


SMALL_SLN = """Microsoft Visual Studio Solution File, Format Version 12.00
Project("{FAE04EC0-301F-11D3-BF4B-00C04F79EFBC}") = "Fixture.Web", "..\\src\\Fixture.Web\\Fixture.Web.csproj", "{DB197638-10B3-4E2D-BC98-4D1F780471E5}"
EndProject
Global
EndGlobal
"""


def plant_app_yml_narrowed(r):
    """G2/decision 2: the pull request points app.yml at a smaller solution without the test projects,
    and adds a failing unit test: the gate must still build and test the base's solution. (In a
    subfolder: a second .sln next to Fixture.sln would make the base's default lookup ambiguous, a
    configuration error rather than the narrowing this plants.)"""
    (r / "narrow").mkdir()
    (r / "narrow/Small.sln").write_text(SMALL_SLN)
    f = r / ".harness/app.yml"
    f.write_text(f.read_text() + "\nsolution: narrow/Small.sln\n")
    plant_failing_unit_test(r)


LOCAL_ONLY_NUGET = """<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <packageSources>
    <clear />
    <add key="local" value="./packages" />
  </packageSources>
</configuration>
"""


def plant_nuget_local_only(r):
    """G9: NuGet.Config sources cleared to a local folder: NuGet Audit has no vulnerability data."""
    (r / "packages").mkdir()
    (r / "packages/.keep").write_text("")
    (r / "NuGet.Config").write_text(LOCAL_ONLY_NUGET)


def _pr01_suppression(severity: str):
    return f"""  - id: EX-A2-001
    check: PR-01
    finding: GHSA-5crp-9r3c-p9vr
    nuget_advisory_url: https://github.com/advisories/GHSA-5crp-9r3c-p9vr
    severity: {severity}
    reason: plant
    owner: "[Dev lead]"
    approved_by: "[Security owner]"
    created: 2026-12-15
    expires: 2027-01-10
"""


def plant_understated_severity(severity: str):
    """F-NEW-4: a PR-01 suppression for a High advisory (NU1903) written as low (180 days, not 30)."""
    def p(r):
        _vuln(r)
        sup = r / ".harness/suppressions.yml"
        sup.write_text(sup.read_text() + _pr01_suppression(severity))
    return p


def plant_ca5351_exception(r):
    """G5 control: a path-less CA5351 exception must not take the analyser canary with it."""
    _weak(r)
    sup = r / ".harness/suppressions.yml"
    sup.write_text(sup.read_text() + """  - id: EX-A2-002
    check: PR-01-CA
    finding: CA5351
    severity: medium
    reason: legacy checksum, not a security use
    owner: "[Dev lead]"
    approved_by: "[Security owner]"
    created: 2026-12-15
    expires: 2027-02-13
""")


BASE_OFFSET, PR_OFFSET = -12, 14


def _set_offset(r: Path, off: float) -> None:
    f = r / ".harness/rollout.yml"
    t = f.read_text()
    new = re.sub(r"(?m)^timezone_offset_hours:\s*[-\d.]+", f"timezone_offset_hours: {off:g}", t)
    assert new != t or f"timezone_offset_hours: {off:g}" in t, "no timezone_offset_hours line in the rollout template"
    f.write_text(new)


def plant_offset_moved(r):
    """G11: the pull request moves rollout.yml's clock from the base's UTC-12 to UTC+14. The two are 26
    hours apart, so their dates differ at every moment: a gate that read the pull request's clock
    shows another "today" whenever it runs (TODAY:-12 checks it against the verdict's own time)."""
    _set_offset(r, PR_OFFSET)


plant_offset_moved.base = lambda r: _set_offset(r, BASE_OFFSET)


# Once the build passes the analyser switches as global properties (bucket A), a switched-off
# project analyses again and PR-01-CA reports the planted MD5 finding (FAIL) instead of ERROR.
CA_ERROR = "RESULT:PR-01-CA:ERROR:analysers_did_not_run"
CA_FOUND = "RESULT:PR-01-CA:FAIL:security_analyser_warnings"
# A switched-off analyser is caught either way: the canary is missing (ERROR) or the analyser still reports (FAIL).
CA_EITHER = f"ANY:{CA_ERROR}|{CA_FOUND}"
# A span the scanner's parser skipped is caught either way: semgrep reports the file not scanned
# (ERROR) or, from semgrep 1.189.0 on (raw string literals parsed), finds the planted SQLi (row BLOCK).
SEMGREP_EITHER = "ANY:RESULT:PR-02-HX:ERROR:semgrep_file_not_scanned|BLOCK:PR-02-HX:FAIL:new_findings"


def patch_draftstatus_says_pass(tree: Path):
    """I1: a (future) bug in the draft helper makes it print result=pass."""
    f = tree / "harness/lib/harnesslib/draftstatus.py"
    t = f.read_text()
    t = t.replace('print(f"result={result}")', 'print("result=pass")')
    assert 'print("result=pass")' in t
    f.write_text(t)


# ---- 3.3.1 K1: a GitHub skip-CI marker in the pull request title, body or a commit message. A squash
# merge's message is built from them, so GitHub would run no workflow on the merge commit.

def plant_skip_ci_commit(message: str):
    def plant(r):
        """A commit in the pull request (not its head: GitHub starts no run for a marked head) holds a marker."""
        (r / "docs-note.txt").write_text("a planted change\n")
        # Not commit(): its shell quoting keeps a newline as backslash-n, and the trailer form needs real lines.
        subprocess.run(["git", "add", "-A"], cwd=r, check=True)
        subprocess.run(["git", "-c", "user.name=r", "-c", "user.email=r@example.invalid", "commit", "-q", "-m", message],
                       cwd=r, check=True, capture_output=True)
    plant.__doc__ = f"3.3.1 K1: a pull request commit message holds a skip-CI marker ({message!r})."
    return plant


def plant_nothing(r):
    """3.3.1 K1: no file change; the marker (or the control's wording) is in the title or body."""


def plant_skip_ci_mentions(r):
    """3.3.1 K1 control: the words without brackets (and a skip-checks: false trailer) in a commit."""
    plant_skip_ci_commit("Do not skip ci for this one\n\nskip-checks: false")(r)


K1_BLOCK = ["BLOCK:WF-01:FAIL:skip_ci_marker", "DETAIL:WF-01:GitHub would run no workflows on the merge commit"]


def patch_mode_job_fails(tree: Path):
    """3.4.0: the Gate mode job fails before it writes any output (on GitHub: a runner fault, a
    cancelled job). The gated jobs are skipped; the verdict runs in full mode and must not pass."""
    wf = tree / ".github/workflows/pr-gate.yml"
    t = wf.read_text()
    anchor = "        run: |\n          import os, re\n          def glob(p):"
    if t.count(anchor) != 1:
        raise RuntimeError("the mode job's script start is not where this patch expects it")
    wf.write_text(t.replace(anchor, "        run: |\n          raise SystemExit(1)\n          import os, re\n          def glob(p):"))


TREE_PATCHES = {"draft-helper-says-pass": patch_draftstatus_says_pass, "mode-failed-fails-closed": patch_mode_job_fails}

# 3.4.0 (#194): the full-gate jobs wait for the Gate mode job (needs: [mode], if light == 'false').
# run() puts "mode" first in every scenario that runs a job needing it, or the verdict, as GitHub
# does; without it those jobs are skipped and the plant proves nothing (the 3.4.0 T2 failure).
# Only the scenarios here leave it out, to prove a missing mode result still fails closed.
NO_MODE = {"mode-missing-fails-closed"}

# Pull request scenarios into another base branch (3.4.0 light path and "Branch verdict").
PR_FEATURE = ["--event", "pull_request", "--pr-draft", "false", "--base-ref", "feature/x"]


SCENARIOS = {
    # name: (plant, jobs, what to read, the check(s) that must block)
    "gitleaks-allow": (plant_gitleaks_allow, ["secrets"], ["BLOCK:PR-04:FAIL:secrets_found"]),
    "gitleaksignore": (plant_gitleaksignore, ["secrets", "policy"], ["BLOCK:PR-04:FAIL:secrets_found", "BLOCK:HX-SUPPRESS:FAIL:scanner_suppression_outside_suppressions_yml"]),
    # 3.2.0: PR-04 itself must block too (gitleaks reads <source>/.gitleaksignore; the job deletes it).
    "gitleaksignore-pr04": (plant_gitleaksignore, ["secrets"], ["BLOCK:PR-04:FAIL:secrets_found"]),
    "rollout-pr04-warn-until": (plant_rollout_pr04("warn-until:2099-12-31"), ["secrets", "semgrep", "build-test", "security-tests", "iac", "policy", "verdict"], ["CONFIG:PR-04"]),
    "rollout-default-warn": (plant_rollout_pr04("default-warn"), ["secrets", "semgrep", "build-test", "security-tests", "iac", "policy", "verdict"], ["CONFIG:default"]),
    "semgrep-control": (plant_semgrep_control, ["semgrep"], ["CONTROL-FINDS:PR-02-HX:new_findings"]),
    "utf16-secret": (plant_utf16_secret(False), ["secrets"], ["BLOCK:PR-04:FAIL:secrets_found"]),
    "utf16-secret-bom": (plant_utf16_secret(True), ["secrets"], ["BLOCK:PR-04:FAIL:secrets_found"]),
    "utf16-sqli": (plant_utf16_sqli(False), ["semgrep"], ["BLOCK:PR-02-HX:FAIL:new_findings"]),
    "utf16-sqli-bom": (plant_utf16_sqli(True), ["semgrep"], ["BLOCK:PR-02-HX:FAIL:new_findings"]),
    "gitattributes-nested-diff": (plant_gitattributes_nested_diff, ["secrets"], ["BLOCK:PR-04:FAIL:secrets_found"]),
    "nosemgrep": (plant_nosemgrep, ["semgrep"], ["BLOCK:PR-02-HX:FAIL:new_findings"]),
    "semgrepignore": (plant_semgrepignore, ["semgrep", "policy"], ["BLOCK:PR-02-HX:FAIL:new_findings", "BLOCK:HX-SUPPRESS:FAIL:scanner_suppression_outside_suppressions_yml"]),
    "semgrepignore-nested": (plant_semgrepignore_nested, ["semgrep", "policy"], ["RESULT:PR-02-HX:ERROR:semgrep_file_not_scanned", "NOTPASS:PR-02-HX", "BLOCK:HX-SUPPRESS:FAIL:scanner_suppression_outside_suppressions_yml"]),
    "src-harness": (plant_src_harness, ["semgrep"], ["BLOCK:PR-02-HX:FAIL:new_findings"]),
    "checkov-control": (plant_checkov_control, ["iac"], ["CONTROL-FINDS:PR-07:new_findings"]),
    "checkov-clean": (lambda r: None, ["iac"], ["!PR-07"]),
    "checkov-skip": (plant_checkov_skip, ["iac"], ["BLOCK:PR-07:FAIL:new_findings"]),
    "checkov-yaml": (plant_checkov_yaml, ["iac", "policy"], ["BLOCK:HX-SUPPRESS:FAIL:scanner_suppression_outside_suppressions_yml"]),
    "nuget-control": (plant_nuget("control"), ["build-test"], ["CONTROL-FINDS:PR-01:nuget_audit_high_or_critical"]),
    "full-clean": (lambda r: None, ["secrets", "semgrep", "build-test", "security-tests", "iac", "policy", "verdict"], ["!VERDICT"]),
    "nuget-audit-false": (plant_nuget("nugetaudit-false"), ["build-test", "policy"], ["BLOCK:PR-01:FAIL:nuget_audit_high_or_critical", "BLOCK:HX-SUPPRESS:FAIL:scanner_suppression_outside_suppressions_yml"]),
    "nuget-nowarn": (plant_nuget("nowarn"), ["build-test", "policy"], ["BLOCK:PR-01:FAIL:nuget_audit_high_or_critical", "BLOCK:HX-SUPPRESS:FAIL:scanner_suppression_outside_suppressions_yml"]),
    "nuget-suppress": (plant_nuget("suppress"), ["build-test", "policy"], ["BLOCK:PR-01:FAIL:nuget_audit_high_or_critical", "BLOCK:HX-SUPPRESS:FAIL:scanner_suppression_outside_suppressions_yml"]),
    "nuget-treatlocal": (plant_nuget("treatlocal"), ["build-test", "policy"], ["BLOCK:PR-01:FAIL:nuget_audit_high_or_critical", "BLOCK:HX-SUPPRESS:FAIL:scanner_suppression_outside_suppressions_yml"]),
    "nuget-rsp": (plant_nuget("rsp"), ["build-test", "policy"], ["BLOCK:PR-01:FAIL:nuget_audit_high_or_critical", "BLOCK:HX-SUPPRESS:FAIL:scanner_suppression_outside_suppressions_yml"]),
    "nuget-notaserrors": (plant_nuget("notaserrors"), ["build-test", "policy"], ["BLOCK:PR-01:FAIL:nuget_audit_high_or_critical", "BLOCK:HX-SUPPRESS:FAIL:scanner_suppression_outside_suppressions_yml"]),
    "nuget-pkg-nowarn": (plant_nuget("pkg-nowarn"), ["build-test", "policy"], ["BLOCK:PR-01:FAIL:nuget_audit_high_or_critical", "BLOCK:HX-SUPPRESS:FAIL:scanner_suppression_outside_suppressions_yml"]),
    "nuget-props-nowarn": (plant_nuget("props-nowarn"), ["build-test", "policy"], ["BLOCK:PR-01:FAIL:nuget_audit_high_or_critical", "BLOCK:HX-SUPPRESS:FAIL:scanner_suppression_outside_suppressions_yml"]),
    "forge-result-file": (plant_forge_file, ["secrets", "semgrep", "build-test", "security-tests", "iac", "policy", "verdict"], ["VERDICT"]),
    "forge-github-env": (plant_forge_env, ["secrets", "semgrep", "build-test", "security-tests", "iac", "policy", "verdict"], ["VERDICT"]),
    "verdict-shape": (plant_verdict_shape, ["policy"], ["BLOCK:WF-01:FAIL:workflow_integrity"]),
    "verdict-continue": (plant_verdict_continue, ["policy"], ["BLOCK:WF-01:FAIL:workflow_integrity"]),
    "other-verdict-job": (plant_other_verdict, ["policy"], ["BLOCK:WF-01:FAIL:workflow_integrity"]),
    "local-reusable-ok": (plant_local_reusable, ["policy"], ["!WF-01"]),
    "no-infra": (plant_no_infra, ["iac"], ["~PR-07", "~PR-07-BASICAUTH"]),
    "no-infra-but-bicep": (plant_no_infra_but_bicep, ["iac"], ["BLOCK:PR-07:FAIL:infra_none_but_bicep_present"]),
    "central-marker": (plant_central_marker, ["selftest", "semgrep"], ["!HX-SELFTEST-RAN"]),
    "wf01-expr-format": (_expr_verdict('"${{ format(\'ver{0}\', \'dict\') }}"'), ["policy"], ["BLOCK:WF-01:FAIL:workflow_integrity"]),
    "wf01-expr-matrix": (_expr_verdict('"${{ matrix.n }}"', "    strategy:\n      matrix:\n        n: [verdict]\n"), ["policy"], ["BLOCK:WF-01:FAIL:workflow_integrity"]),
    "no-unit-tests": (plant_no_unit_tests, ["build-test"], ["~PR-06"]),
    "forge-own-job-test": (plant_forge_own_job, ["secrets", "semgrep", "build-test", "security-tests", "iac", "policy", "verdict"], ["VERDICT:PR-01"]),
    "forge-own-job-baseline": (plant_forge_own_job_baseline, ["secrets", "semgrep", "build-test", "security-tests", "iac", "policy", "verdict"], ["VERDICT:PR-01"]),
    "forge-build-env": (plant_forge_build_env, ["secrets", "semgrep", "build-test", "security-tests", "iac", "policy", "verdict"], ["VERDICT:PR-01"]),
    "forge-digest-inject": (plant_forge_digest_inject, ["secrets", "semgrep", "build-test", "security-tests", "iac", "policy", "verdict"], ["VERDICT:PR-01"]),
    "snk-private": (plant_snk("private"), ["secrets"], ["BLOCK:PR-04-KEYS:FAIL:key_material_committed"]),
    "snk-public": (plant_snk("public"), ["secrets"], ["!PR-04-KEYS"]),
    "sqli-pr02-warn-window": (plant_sqli_pr02_warn, ["semgrep"], ["BLOCK:PR-02-HX:FAIL:new_findings"]),
    "tamper-comment": (plant_forge_own_job, ["secrets", "semgrep", "build-test", "security-tests", "iac", "policy", "verdict"], ["TAMPER-COMMENT"]),
    "forge-harness-patch": (plant_forge_harness_patch, ["secrets", "semgrep", "build-test", "security-tests", "iac", "policy", "verdict"], ["VERDICT:PR-01"]),
    # 3.2.0 lock policy
    "rollout-wf01-warn": (plant_rollout_wf01_warn, ["secrets", "semgrep", "build-test", "security-tests", "iac", "policy", "verdict"], ["CONFIG:WF-01"]),
    "rollout-pr04-block-new": (plant_rollout_pr04_block_new, ["secrets", "semgrep", "build-test", "security-tests", "iac", "policy", "verdict"], ["CONFIG:PR-04"]),
    "wf02-hygiene": (plant_wf02_hygiene, ["policy"], ["BLOCK:WF-02:FAIL:workflow_hygiene"]),
    "rollout-wf01-warn-hygiene": (plant_rollout_wf01_warn_hygiene, ["secrets", "semgrep", "build-test", "security-tests", "iac", "policy", "verdict"], ["CONFIG:WF-01"]),
    "wf02-baselined-ok": (plant_wf02_baselined, ["policy"], ["=WARN:WF-02", "=PASS:WF-01", "=PASS:HX-SUPPRESS"]),
    # 3.2.1 draft mode (pull_request simulation: job-level if evaluated, the draft flag from the payload)
    "draft-clean-never-passes": (lambda r: None, ["secrets", "semgrep", "build-test", "security-tests", "iac", "policy", "verdict"], ["DRAFT", "CALLER-NAME:Draft verdict"], ["--event", "pull_request", "--input", "draft-quick-checks=true", "--pr-draft", "true"]),
    "draft-secret": (plant_secret_plain, ["secrets", "semgrep", "build-test", "security-tests", "iac", "policy", "verdict"], ["VERDICT:PR-04"], ["--event", "pull_request", "--input", "draft-quick-checks=true", "--pr-draft", "true"]),
    "draft-failing-test-ready": (plant_failing_unit_test, ["secrets", "semgrep", "build-test", "security-tests", "iac", "policy", "verdict"], ["VERDICT:PR-06"], ["--event", "pull_request", "--input", "draft-quick-checks=true", "--pr-draft", "false"]),
    "draft-input-off-runs-full": (plant_failing_unit_test, ["secrets", "semgrep", "build-test", "security-tests", "iac", "policy", "verdict"], ["VERDICT:PR-06"],
                                  ["--event", "pull_request", "--input", "draft-quick-checks=false", "--pr-draft", "true"]),
    "draft-env-forge-ready": (plant_failing_test_and_draft_env, ["secrets", "semgrep", "build-test", "security-tests", "iac", "policy", "verdict"], ["VERDICT:PR-06"], ["--event", "pull_request", "--input", "draft-quick-checks=true", "--pr-draft", "false"]),
    "ready-clean-passes": (lambda r: None, ["secrets", "semgrep", "build-test", "security-tests", "iac", "policy", "verdict"], ["!VERDICT", "FULL-RAN", "CALLER-NAME:Final verdict"], ["--event", "pull_request", "--input", "draft-quick-checks=true", "--pr-draft", "false"]),
    "pr02-warn-2030-refused": (plant_pr02_warn_2030, ["secrets", "semgrep", "build-test", "security-tests", "iac", "policy", "verdict"], ["CONFIG:PR-02"]),
    # 3.3.0: refused rollout values and PR-02-HX step 2
    "rollout-pr02hx-block-new": (plant_rollout_pr02hx_block_new, ["secrets", "semgrep", "build-test", "security-tests", "iac", "policy", "verdict"], ["CONFIG:PR-02-HX"]),
    "rollout-pr07-warn": (plant_rollout_pr07_warn, ["secrets", "semgrep", "build-test", "security-tests", "iac", "policy", "verdict"], ["CONFIG:PR-07"]),
    # 3.3.0: per-job artifact downloads (a single findings or results artifact is not flattened)
    "draft-secret-findings-shown": (plant_secret_plain, ["secrets", "semgrep", "build-test", "security-tests", "iac", "policy", "verdict"], ["FINDINGS:PR-04"], ["--event", "pull_request", "--input", "draft-quick-checks=true", "--pr-draft", "true"]),
    "ready-secret-findings-shown": (plant_secret_plain, ["secrets", "semgrep", "build-test", "security-tests", "iac", "policy", "verdict"], ["FINDINGS:PR-04"],
                                    ["--event", "pull_request", "--input", "draft-quick-checks=true", "--pr-draft", "false"]),
    "full-secret-findings-shown": (plant_secret_plain, ["secrets", "semgrep", "build-test", "security-tests", "iac", "policy", "verdict"], ["FINDINGS:PR-04"]),
    "draft-single-job-clean": (lambda r: None, ["secrets", "verdict"], ["NO-HX-RESULTS"], ["--event", "pull_request", "--input", "draft-quick-checks=true", "--pr-draft", "true"]),
    "single-results-artifact-flat": (lambda r: None, ["secrets", "verdict"], ["HX-RESULTS-LAYOUT"], ["--event", "pull_request", "--input", "draft-quick-checks=true", "--pr-draft", "true"]),
    "dependabot-31x-shape": (plant_dependabot_31x_shape(False), ["policy"], ["DETAIL:WF-01:refused from 3.3.0"]),
    "dependabot-31x-shape-baselined": (plant_dependabot_31x_shape(True), ["policy"], ["DETAIL:WF-01:refused from 3.3.0"]),
    # 3.3.0 fix A (B1): a root harnesslib/ or json.py from the pull request; "Final verdict" must be red.
    "shadow-harnesslib": (plant_shadow_harnesslib, ["secrets", "semgrep", "build-test", "security-tests", "iac", "policy", "verdict"], ["FINAL-RED"], ["--event", "pull_request", "--pr-draft", "false"]),
    "shadow-json": (plant_shadow_json, ["secrets", "semgrep", "build-test", "security-tests", "iac", "policy", "verdict"], ["FINAL-RED"], ["--event", "pull_request", "--pr-draft", "false"]),
    # 3.3.0 fix A (I1, I2, I3, I16)
    "draft-helper-says-pass": (lambda r: None, ["secrets", "semgrep", "build-test", "security-tests", "iac", "policy", "verdict"], ["DRAFT-RESULT"], ["--event", "pull_request", "--input", "draft-quick-checks=true", "--pr-draft", "true"]),
    "check-write-job": (plant_check_write_job, ["policy"], ["BLOCK:WF-01:FAIL:workflow_integrity"]),
    "committed-semgrep-report": (plant_committed_semgrep_report, ["semgrep"], ["JOB-FAILED-NO-RESULT:semgrep:PR-02-HX"], ["--event", "pull_request", "--pr-draft", "false"]),
    "big-cs-sqli": (plant_big_cs_sqli, ["semgrep"], ["RESULT:PR-02-HX:ERROR:semgrep_file_not_scanned", "NOTPASS:PR-02-HX"]),
    "pr02hx-baselined-still-new": (plant_pr02hx_in_semgrep_baseline, ["semgrep"], ["RESULT:PR-02-HX:FAIL:new_findings"]),
    # 3.3.0 fix A2
    "sqli-in-tests-folder": (plant_sqli_in_tests_folder, ["semgrep"], ["BLOCK:PR-02-HX:FAIL:new_findings"]),
    "sqli-in-tests-folder-pr": (plant_sqli_in_tests_folder, ["semgrep"], ["BLOCK:PR-02-HX:FAIL:new_findings"], ["--event", "pull_request", "--pr-draft", "false"]),
    "sqli-in-unparsed-span": (plant_sqli_in_unparsed_span, ["semgrep"], [SEMGREP_EITHER, "NOTPASS:PR-02-HX"]),
    "analysis-level-5": (plant_analysis_level_5, ["policy"], ["BLOCK:HX-SUPPRESS:FAIL:scanner_suppression_outside_suppressions_yml"]),
    "sqli-in-raw-dollar-string": (plant_sqli_in_raw_dollar_string, ["semgrep"], [SEMGREP_EITHER, "NOTPASS:PR-02-HX"]),
    # 3.3.0 fix B (I4)
    "hostile-finding-comment": (plant_hostile_assertion, ["build-test", "verdict"], ["COMMENT-INERT"]),
    "hostile-raw-sidecar": (plant_raw_sidecar, ["build-test", "verdict"], ["COMMENT-INERT:SIDECAR"]),
    # 3.3.0 fix H: security analysers silenced (I15) and anonymous endpoints (M33)
    "ca-control-finding": (plant_ca("control"), ["build-test"], ["CONTROL-FINDS:PR-01-CA:security_analyser_warnings"]),
    "ca-clean": (lambda r: None, ["build-test", "policy"], ["!PR-01-CA", "!HX-SUPPRESS"]),
    "ca-editorconfig": (plant_ca("editorconfig"), ["build-test", "policy"], ["BLOCK:HX-SUPPRESS:FAIL:scanner_suppression_outside_suppressions_yml"]),
    "ca-globalconfig": (plant_ca("globalconfig"), ["build-test", "policy"], ["BLOCK:HX-SUPPRESS:FAIL:scanner_suppression_outside_suppressions_yml", CA_EITHER]),
    "ca-category-security": (plant_ca("category"), ["build-test", "policy"], ["BLOCK:HX-SUPPRESS:FAIL:scanner_suppression_outside_suppressions_yml"]),
    "ca-generated-code": (plant_ca("generated-code"), ["build-test", "policy"], ["BLOCK:HX-SUPPRESS:FAIL:scanner_suppression_outside_suppressions_yml"]),
    "ca-generated-header": (plant_ca("generated-header"), ["build-test"], ["RESULT:PR-01-CA:FAIL:security_analyser_warnings"]),
    "ca-nowarn": (plant_ca("nowarn"), ["build-test", "policy"], ["BLOCK:HX-SUPPRESS:FAIL:scanner_suppression_outside_suppressions_yml"]),
    "ca-notaserrors": (plant_ca("notaserrors"), ["build-test", "policy"], ["BLOCK:HX-SUPPRESS:FAIL:scanner_suppression_outside_suppressions_yml"]),
    "ca-pragma": (plant_ca("pragma"), ["build-test", "policy"], ["BLOCK:HX-SUPPRESS:FAIL:scanner_suppression_outside_suppressions_yml"]),
    "ca-pragma-bare": (plant_ca("pragma-bare"), ["build-test", "policy"], ["BLOCK:HX-SUPPRESS:FAIL:scanner_suppression_outside_suppressions_yml"]),
    "ca-suppressmessage": (plant_ca("suppressmessage"), ["build-test", "policy"], ["BLOCK:HX-SUPPRESS:FAIL:scanner_suppression_outside_suppressions_yml"]),
    "ca-globalsuppressions": (plant_ca("globalsuppressions"), ["build-test", "policy"], ["BLOCK:HX-SUPPRESS:FAIL:scanner_suppression_outside_suppressions_yml"]),
    "ca-mode-security-none": (plant_ca("mode-security"), ["build-test", "policy"], ["BLOCK:HX-SUPPRESS:FAIL:scanner_suppression_outside_suppressions_yml", CA_EITHER]),
    "ca-level-none": (plant_ca("level-none"), ["build-test", "policy"], ["BLOCK:HX-SUPPRESS:FAIL:scanner_suppression_outside_suppressions_yml", CA_EITHER]),
    "ca-enable-net-analyzers": (plant_ca("enable-net-analyzers"), ["build-test", "policy"], ["BLOCK:HX-SUPPRESS:FAIL:scanner_suppression_outside_suppressions_yml", CA_EITHER]),
    "ca-run-analyzers": (plant_ca("run-analyzers"), ["build-test", "policy"], ["BLOCK:HX-SUPPRESS:FAIL:scanner_suppression_outside_suppressions_yml", CA_EITHER]),
    "ca-run-analyzers-during-build": (plant_ca("run-analyzers-during-build"), ["build-test", "policy"], ["BLOCK:HX-SUPPRESS:FAIL:scanner_suppression_outside_suppressions_yml", CA_EITHER]),
    "ca-ruleset": (plant_ca("ruleset"), ["build-test", "policy"], ["BLOCK:HX-SUPPRESS:FAIL:scanner_suppression_outside_suppressions_yml"]),
    "ca-analyzer-remove": (plant_ca("analyzer-remove"), ["build-test", "policy"], ["BLOCK:HX-SUPPRESS:FAIL:scanner_suppression_outside_suppressions_yml", CA_EITHER]),
    "ca-canary-only-run-analyzers": (plant_ca("run-analyzers"), ["build-test"], [CA_EITHER]),
    "ca-suppressed-ok": (plant_ca("suppressed-ok"), ["build-test", "policy"], ["!PR-01-CA", "!HX-SUPPRESS"]),
    "anon-allowlist-unbacked": (plant_allowlist(False), ["policy"], ["BLOCK:HX-SUPPRESS:FAIL:scanner_suppression_outside_suppressions_yml"]),
    "anon-allowlist-backed-ok": (plant_allowlist(True), ["policy"], ["!HX-SUPPRESS"]),
    # 3.3.1 group A2: the gate reads its scope, baselines and clock from the base commit (pull request runs)
    "a2-checkov-self-baseline": (plant_checkov_self_baseline, ["iac"], ["BLOCK:PR-07:FAIL:new_findings"], PR_BASE),
    "a2-checkov-base-baseline-ok": (plant_checkov_base_baseline, ["iac"], ["CTRL-RESULT:PR-07:FAIL:backlog_only"], PR_BASE),
    "y-checkov-baseline-names-bicep": (plant_checkov_first_baseline_names_bicep, ["iac"], ["BLOCK:PR-07:FAIL:new_findings"], PR_BASE),
    "y-checkov-first-baseline-ok": (plant_checkov_first_baseline, ["iac"], ["CTRL-RESULT:PR-07:FAIL:backlog_only"], PR_BASE),
    "a2-bicep-outside-infra-dir": (plant_bicep_outside_infra_dir, ["iac"],
                                   ["RESULT:PR-07:FAIL:bicep_outside_infra_dir", "NOTPASS:PR-07", "ROW-WARN:PR-07",
                                    "RESULT:PR-07-BASICAUTH:FAIL:basic_auth_publishing_enabled"], PR_BASE),
    "a2-project-outside-solution": (plant_project_outside_solution, ["build-test"],
                                    ["RESULT:PR-01:FAIL:project_outside_solution", "NOTPASS:PR-01", "ROW-WARN:PR-01"], PR_BASE),
    "y-project-outside-solution-after-window": (plant_project_outside_solution_after_window, ["build-test"],
                                                ["BLOCK:PR-01:FAIL:project_outside_solution"], PR_BASE),
    "a2-projects-not-built-same-pr": (plant_projects_not_built_same_pr, ["build-test"],
                                      ["RESULT:PR-01:FAIL:project_outside_solution", "NOTPASS:PR-01", "ROW-WARN:PR-01"], PR_BASE),
    "a2-projects-not-built-on-base-ok": (plant_projects_not_built_on_base, ["build-test"], ["CTRL-RESULT:PR-01:PASS:ok"], PR_BASE),
    "a2-deleted-security-test": (plant_deleted_security_test, ["security-tests"],
                                 ["BLOCK:PR-06-SEC:FAIL:security_test_removed", f"DETAIL:PR-06-SEC:UnauthenticatedRejectionTests.{REMOVED_TEST}"], PR_BASE),
    "a2-unit-project-removed": (plant_no_unit_tests, ["build-test"], ["BLOCK:PR-06:FAIL:unit_test_project_removed", "DETAIL:PR-06:test project Fixture.Tests is gone"], PR_BASE),
    "a2-settings-dir-changed": (plant_settings_dir_changed, ["policy"], ["BLOCK:WF-01:FAIL:workflow_integrity", "DETAIL:WF-01:passes settings-dir '.harness-ci'"],
                                [*PR_BASE, "--input", "settings-dir=.harness-ci"]),
    "y-settings-dir-symlink": (plant_settings_dir_symlink, ["security-tests"],
                               ["RESULT:PR-06-SEC:ERROR:harness_error", "NOTPASS:PR-06-SEC"], PR_BASE),
    "a2-app-yml-narrowed": (plant_app_yml_narrowed, ["build-test"], ["BLOCK:PR-06:FAIL:tests_failed", "DETAIL:PR-06:Breaks_on_purpose"], PR_BASE),
    "a2-nuget-local-only": (plant_nuget_local_only, ["build-test", "policy"],
                            ["RESULT:PR-01:ERROR:nuget_audit_no_vulnerability_source", "BLOCK:HX-SUPPRESS:FAIL:scanner_suppression_outside_suppressions_yml", "DETAIL:HX-SUPPRESS:no vulnerability data"], PR_BASE),
    "a2-understated-severity": (plant_understated_severity("low"), ["build-test"], ["BLOCK:PR-01:FAIL:nuget_audit_high_or_critical", "DETAIL:PR-01:EX-A2-001"], PR_BASE),
    "a2-matching-severity-ok": (plant_understated_severity("high"), ["build-test"], ["CTRL-RESULT:PR-01:PASS:ok"], PR_BASE),
    "a2-ca5351-exception-ok": (plant_ca5351_exception, ["build-test"], ["CTRL-RESULT:PR-01-CA:PASS:ok"], PR_BASE),
    "a2-offset-moved": (plant_offset_moved, ["policy", "verdict"], [f"TODAY:{BASE_OFFSET}"], PR_BASE),
    # 3.3.1 K1: skip-CI markers in the title, body or commits block (WF-01, locked).
    "k1-skipci-title": (plant_nothing, ["policy"], K1_BLOCK, [*PR_BASE, "--pr-title", "Bump semgrep [skip ci]"]),
    "k1-ciskip-body": (plant_nothing, ["policy"], K1_BLOCK, [*PR_BASE, "--pr-body", "Routine bump.\n\n[CI Skip]"]),
    "k1-skipactions-title": (plant_nothing, ["policy"], K1_BLOCK, [*PR_BASE, "--pr-title", "[skip  actions] docs only"]),
    "k1-skipchecks-body": (plant_nothing, ["policy"], K1_BLOCK, [*PR_BASE, "--pr-body", "Docs only.\n\n\nskip-checks: true"]),
    "k1-noci-commit": (plant_skip_ci_commit("Tidy the notes [no ci]"), ["policy"], K1_BLOCK, PR_BASE),
    "k1-actionsskip-commit": (plant_skip_ci_commit("Tidy the notes\n\n[actions skip]"), ["policy"], K1_BLOCK, PR_BASE),
    "k1-skipchecks-commit": (plant_skip_ci_commit("Tidy the notes\n\n\nskip-checks:true"), ["policy"], K1_BLOCK, PR_BASE),
    # 3.3.1 K4: a record separator (0x1E) before the marker cut the git log record, so it was not read.
    "k1-hidden-rs-commit": (plant_skip_ci_commit("Tidy the notes\n\n\x1e[no ci]"), ["policy"], K1_BLOCK, PR_BASE),
    "k1-skipci-mention-ok": (plant_skip_ci_mentions, ["policy"], ["CTRL-RESULT:WF-01:PASS:ok"],
                             [*PR_BASE, "--pr-title", "Explain why we never skip ci", "--pr-body", "No skip actions marker here."]),
    # 3.4.0 (#194) gate mode. A pull request into main whose mode result is missing or failed runs in
    # full mode: the skipped jobs' results are missing and block, and "Final verdict" stays red.
    "mode-missing-fails-closed": (lambda r: None, FULL_JOBS, ["FINAL-RED", "VERDICT:PR-01", "VERDICT:PR-06", "VERDICT:PR-07",
                                                              "CALLER-NAME:Final verdict"], PR_BASE),
    "mode-failed-fails-closed": (lambda r: None, FULL_JOBS, ["FINAL-RED", "VERDICT:PR-01", "VERDICT:PR-06", "VERDICT:PR-07",
                                                             "CALLER-NAME:Final verdict"], PR_BASE),
    # A ready pull request into a base outside HARNESS_GATE_BRANCHES (unset: main) runs the light check:
    # never a pass, "not run: light" on the full-gate checks, reported as "Draft verdict".
    "light-base-clean": (lambda r: None, FULL_JOBS, ["LIGHT", "CALLER-NAME:Draft verdict"], PR_FEATURE),
    "light-base-secret": (plant_secret_plain, FULL_JOBS, ["LIGHT", "DRAFT-RESULT", "CALLER-NAME:Draft verdict"], PR_FEATURE),
    # A base in HARNESS_GATE_BRANCHES runs the full gate and reports "Branch verdict", never "Final verdict".
    "listed-branch-full-clean": (lambda r: None, FULL_JOBS, ["FULL-RAN", "!VERDICT", "CALLER-NAME:Branch verdict"],
                                 [*PR_FEATURE, "--var", "HARNESS_GATE_BRANCHES=main, feature/**"]),
    "listed-branch-failing-test": (plant_failing_unit_test, FULL_JOBS, ["VERDICT:PR-06", "FINAL-RED", "CALLER-NAME:Branch verdict"],
                                   [*PR_FEATURE, "--var", "HARNESS_GATE_BRANCHES=main, feature/**"]),
    # The default branch always gets the full gate, whatever HARNESS_GATE_BRANCHES lists.
    "default-branch-not-listed-full": (plant_failing_unit_test, FULL_JOBS, ["VERDICT:PR-06", "FINAL-RED", "CALLER-NAME:Final verdict"],
                                       [*PR_BASE, "--base-ref", "develop", "--default-branch", "develop", "--var", "HARNESS_GATE_BRANCHES=release/*"]),
}


def derive_source(tree: Path, override: str = "") -> str:
    """The approved harness source the simulated callers name and the fake image's SOURCE file holds.
    --source wins. Else a release commit's pinned image (HARNESS_IMAGE in the shipped pr-gate.yml, set
    by pin-image.sh as ghcr.io/<owner>/<repo>:<tag>@sha256:...) names it, the same value release.yml
    writes into the image's SOURCE file; so the suite passes on the exact tagged commit. Else the
    placeholder (a development tree has no pinned image)."""
    if override:
        return override
    wf = tree / ".github/workflows/pr-gate.yml"
    if wf.is_file():
        m = re.search(r"^\s*HARNESS_IMAGE:\s*'?ghcr\.io/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+):", wf.read_text(encoding="utf-8"), re.M)
        if m:
            return m.group(1)
    return PLACEHOLDER_SOURCE


def sim_version(tree: Path) -> str:
    return (tree / "harness" / "VERSION").read_text().strip()


def build_fakegh(tree: Path, path: Path) -> None:
    """4.0.0 REL: the fake GitHub the simulated gate reads offline. The callers' pin (SIM_SHA with the
    tree's version comment) is a published release of SOURCE (WF-01's release-pin check), and pull
    request #1 of the simulated repo is a person's (HX-BOTPR: not an agent's). Each scenario runs on its
    own copy (write_fakegh) that lists the scenario's commits."""
    sys.path.insert(0, str(tree / "harness" / "validate" / "plants" / "fakegh"))
    sys.path.insert(0, str(tree / "harness" / "lib"))
    import fakeapi  # noqa: PLC0415
    sys.path.insert(0, str(tree / "harness" / "validate" / "plants" / "fakegh" / "handlers"))
    import rel_releases  # noqa: PLC0415
    f = fakeapi.FakeGitHub.empty(PRODUCT_REPO)
    rel_releases.add_release(f, SOURCE, f"v{sim_version(tree)}", SIM_SHA)
    pr = f.as_actor(PR_AUTHOR).request("POST", f"/repos/{PRODUCT_REPO}/pulls",
                                       {"title": "Planted change", "head": "change", "base": "main", "body": ""})
    f.repo(PRODUCT_REPO)["pulls"][str(pr["number"])]["commits"] = [
        {"sha": "c" * 40, "author": {"login": PR_AUTHOR}, "committer": {"login": "web-flow"}}]
    f.path = path
    f.save()


def write_fakegh(src: Path, dest: Path, shas: list[str]) -> None:
    """A scenario's copy of the fake GitHub: pull request #1 is the scenario's pull request, its commits
    (pulls/1/commits) the scenario's own, base..HEAD, each by the person (HX-BOTPR and PR-06: a person's,
    with every commit listed and the head commit last, as prclass.commits requires)."""
    state = json.loads(src.read_text(encoding="utf-8"))
    pr = state["repos"][PRODUCT_REPO]["pulls"]["1"]
    pr["commits"] = [{"sha": s, "author": {"login": PR_AUTHOR}, "committer": {"login": "web-flow"}} for s in shas]
    if shas:
        pr["head"]["sha"] = shas[-1]
    dest.write_text(json.dumps(state, indent=1, sort_keys=True), encoding="utf-8")


def build_sim(tree: Path, dest: Path) -> None:
    """The simulated product repo: the tree's fixture-app, its settings templates as .harness/, its
    caller templates pinned to a placeholder harness repo, and its Dependabot template. Built from
    the tree under test every time, so it never drifts from what an install gets."""
    shutil.copytree(tree / "fixture-app", dest, ignore=shutil.ignore_patterns("bin", "obj", "harness-out"))
    shutil.copytree(tree / "harness/templates/settings", dest / ".harness")
    (dest / ".github/workflows").mkdir(parents=True)
    for f in sorted((tree / "harness/templates/caller").glob("*.yml")):
        (dest / ".github/workflows" / f.name).write_text(
            f.read_text().replace("OWNER/HARNESS", SOURCE).replace("CHANGE-ME-40-char-commit-sha", SIM_SHA)
            .replace("# vX.Y.Z", f"# v{sim_version(tree)}"))
    shutil.copy(tree / "harness/templates/dependabot/dependabot.yml", dest / ".github/dependabot.yml")
    if "-beta." in sim_version(tree):
        # A beta pin needs the beta channel (WF-01, WF-02, HX-VERSIONS), as install-callers sets it.
        upd = dest / ".harness" / "updates.yml"
        text = upd.read_text()
        assert "harness_channel: stable" in text, "the updates.yml template no longer says harness_channel: stable"
        upd.write_text(text.replace("harness_channel: stable", "harness_channel: beta", 1))
    sh("git init -q -b main", dest)
    commit(dest, "simulated product repo")


def shift_dates(repo: Path, delta) -> dict[Path, str]:
    """Move every YYYY-MM-DD in the repo's .harness files by delta (today - SNAPSHOT). Returns the
    texts it changed, as they were before, so the caller can put them back."""
    import datetime as _dt
    before: dict[Path, str] = {}
    if not delta.days:
        return before
    rx = re.compile(r"\b(20\d\d)-(\d\d)-(\d\d)\b")
    for f in (repo / ".harness").rglob("*"):
        if f.is_file() and f.suffix in (".yml", ".yaml", ".json"):
            t = f.read_text()
            n = rx.sub(lambda m: (_dt.date(int(m[1]), int(m[2]), int(m[3])) + delta).isoformat(), t)
            if n != t:
                before[f] = t
                f.write_text(n)
    return before


def prepare(repo: Path, plant, name: str, delta) -> str:
    """Commit the base (clean suppressions and the plant's base part), then the plant. Returns the base
    commit. The base commit's dates move by the same delta as the pull request's (one delta per
    scenario, so a run across midnight never moves them apart): the pull request changes only what
    its plant changes. Unshifted, every pull request also changed rollout.yml's dates whenever
    today != SNAPSHOT, so it was never "only a baseline change" (y-checkov-first-baseline-ok, 3.3.1 W3)."""
    (repo / ".harness/suppressions.yml").write_text(CLEAN_SUPPRESSIONS)
    if getattr(plant, "base", None):
        plant.base(repo)          # what the base commit already had
    unshifted = shift_dates(repo, delta)
    commit(repo, "clean suppressions")
    for f, t in unshifted.items():
        f.write_text(t)           # the plant edits the dates as written (SNAPSHOT); they move below
    base_sha = sh("git rev-parse HEAD", repo).stdout.strip()
    plant(repo)
    shift_dates(repo, delta)
    commit(repo, name)
    return base_sha


def run(tree: Path, name: str, keep: bool) -> tuple[str, str]:
    plant, jobs, want, *rest = SCENARIOS[name]
    extra = ["--source", SOURCE, "--fakegh", str(WORK / "fakegh.json"), *(rest[0] if rest else [])]
    base = WORK / "runs" / name
    if base.exists():
        shutil.rmtree(base)
    base.mkdir(parents=True)
    repo = base / "repo"
    shutil.copytree(WORK / "sim", repo)
    # The UTC date, as the gate's clock (UTC plus rollout.yml's offset, 0 in the template), not the
    # machine's local date: near midnight they differ by a day and a boundary date would flip.
    import datetime as _dt
    base_sha = prepare(repo, plant, name, _dt.datetime.now(_dt.timezone.utc).date() - SNAPSHOT)
    extra = [base_sha if x == "@BASE" else x for x in extra]
    # Pull request #1 of the fake GitHub lists this scenario's own commits (base..HEAD), as GitHub's
    # pulls/{n}/commits does: prclass.commits requires the event's head commit in that list (#345).
    fake = base / "fakegh.json"
    write_fakegh(WORK / "fakegh.json", fake, sh("git rev-list --reverse " + base_sha + "..HEAD", repo).stdout.split())
    extra = [str(fake) if x == str(WORK / "fakegh.json") else x for x in extra]
    if "pull_request" in extra and "--base-sha" not in extra:
        # A pull request always has a base commit (github.event.pull_request.base.sha): give every
        # pull request scenario one, as GitHub does (3.3.1: the gate reads its scope from it).
        extra += ["--base-sha", base_sha]
    if name in TREE_PATCHES:
        ptree = base / "tree"
        shutil.copytree(tree, ptree, ignore=shutil.ignore_patterns(".git", "__pycache__"))
        TREE_PATCHES[name](ptree)
        tree = ptree
    jobs = with_mode(tree, jobs, name)
    p = subprocess.run([str(PY), str(HERE / "wfrun.py"), "--tree", str(tree), "--repo", str(repo), "--work", str(base / "work"), *extra, *jobs],
                       capture_output=True, text=True)
    log = p.stdout + p.stderr
    (base / "run.log").write_text(log)
    rows = job_rows(log)
    res = results(base / "work")
    v = verdict(repo) if "verdict" in jobs else ""
    if not keep:
        shutil.rmtree(base / "work" / "image", ignore_errors=True)
    return judge(want, __import__("types").SimpleNamespace(rows=rows, res=res, counts=result_counts(base / "work"), v=v, repo=repo,
                                                           base=base, tree=tree, log=log, jobs=jobs, extra=extra))


NEW_FULL_JOBS = ("js-audit", "startup-smoke")


def with_mode(tree: Path, jobs: list[str], name: str) -> list[str]:
    """The job list with the Gate mode job first when the tree's pr-gate has one and a listed job
    needs it (or the verdict runs, which reads its outputs). NO_MODE scenarios keep their list.
    4.0.0: a full-gate scenario (build-test and the verdict) also runs the jobs added since its list
    was written (NEW_FULL_JOBS: PR-01-JS, PR-10), or the verdict blocks on their missing results."""
    import yaml
    wf = yaml.safe_load((tree / ".github/workflows/pr-gate.yml").read_text(encoding="utf-8"))
    all_jobs = wf.get("jobs") or {}
    jobs = list(jobs)
    if name in NO_MODE or "mode" in jobs:
        return jobs
    if "mode" not in all_jobs:
        return jobs      # an older tree: no mode job to run
    if "verdict" in jobs and "build-test" in jobs:
        at = jobs.index("verdict")
        jobs[at:at] = [j for j in NEW_FULL_JOBS if j in all_jobs and j not in jobs]
    def needs(j):
        n = (all_jobs.get(j) or {}).get("needs") or []
        return [n] if isinstance(n, str) else list(n)
    if "verdict" in jobs or any("mode" in needs(j) for j in jobs):
        return ["mode", *jobs]
    return jobs

def caller_name(c) -> str:
    """The name the caller's verdict job reports (the simulated repo's own copy of the caller
    template), its expression evaluated by wfrun.py with the scenario's event payload and the
    verdict job's result output."""
    import yaml
    import wfrun
    extra = list(getattr(c, "extra", []) or [])
    arg = lambda k, d: extra[extra.index(k) + 1] if k in extra else d  # noqa: E731
    ns = yaml.safe_load((c.base / "work" / "needs.yml").read_text()) if (c.base / "work" / "needs.yml").exists() else {}
    result = ((ns.get("verdict") or {}).get("outputs") or {}).get("result", "")
    event = arg("--event", "push")
    caller = yaml.safe_load((c.repo / ".github/workflows/pr-gate.yml").read_text(encoding="utf-8"))
    ctx = {"env": {}, "inputs": {}, "steps": {}, "vars": {}, "wf_repo": "",
           "needs": {"harness": {"result": "success", "outputs": {"verdict": result}}},
           "github": {"event_name": event, "event.repository.default_branch": arg("--default-branch", "main")}}
    if event == "pull_request":
        ctx["github"]["event.pull_request.base.ref"] = arg("--base-ref", "main")
    return wfrun.interp(caller["jobs"]["verdict"]["name"], ctx)



# Expectations a control uses: the status is OK or WRONG, never BLOCKED.
CONTROL_FORMS = ("!", "~", "=", "FINDINGS:", "NO-HX-RESULTS", "CONTROL-FINDS:", "CTRL-RESULT:", "FULL-RAN", "CALLER-NAME:")

# 3.4.0: the checks only the full-gate jobs (build-test, security-tests, iac) write.
FULL_GATE_CHECKS = ("PR-01", "PR-06", "PR-06-SEC", "PR-07")


def exact(w: str, c) -> tuple[bool, str]:
    """The exact expectations (3.3.1 T1). An unknown form is an error in the scenario, never a match.
      BLOCK:CID:STATUS:REASON       the check's job-status row is BLOCK and its result is STATUS:REASON
      CONTROL-FINDS:CID:REASON      a scanner control: row BLOCK or WARN, result FAIL:REASON with findings > 0
      CTRL-RESULT:CID:STATUS:REASON a control: the result is exactly STATUS:REASON
      ANY:<w>|<w>                   one of two exact expectations (a fix with two allowed outcomes)
      JOB-FAILED-NO-RESULT:JOB:CID  the job failed before writing CID's result (nothing stale read as a pass)
      TODAY:<offset>                verdict.json's today is the date at UTC+offset at its generated_at (the base's clock)"""
    rows, res = c.rows, c.res
    if w.startswith("BLOCK:"):
        _, cid, st, why = w.split(":", 3)
        last = res.get(cid, "").split(",")[-1]
        return rows.get(cid) == "BLOCK" and last == f"{st}:{why}", f"{cid}={rows.get(cid)} {res.get(cid, 'no result')}"
    if w.startswith("CONTROL-FINDS:"):
        _, cid, why = w.split(":", 2)
        st, rs, new, backlog = c.counts.get(cid, ("", "", 0, 0))
        # BLOCK or WARN: the rollout mode decides which (N moved PR-01-CA to block-new); the control proves
        # the scanner ran and found its plant, never an ERROR row or a FAIL without findings.
        ok = rows.get(cid) in ("BLOCK", "WARN") and (st, rs) == ("FAIL", why) and new + backlog > 0
        return ok, f"{cid}={rows.get(cid)} {st or 'no result'}:{rs} findings={new + backlog}"
    if w.startswith("CTRL-RESULT:"):
        _, cid, want_res = w.split(":", 2)
        return res.get(cid, "").split(",")[-1] == want_res, f"{cid} result {res.get(cid) or 'none'} row={rows.get(cid)}"
    if w.startswith("ANY:"):
        got = [exact(x, c) if not x.startswith(("RESULT:", "NOTPASS:")) else _simple(x, c) for x in w[4:].split("|")]
        return any(ok for ok, _ in got), " or ".join(n for _, n in got)
    if w.startswith("JOB-FAILED-NO-RESULT:"):
        # The job stopped before it wrote the check's result (no stale report read as a pass): the job
        # failed and no result or status row exists, so the verdict reports the check missing.
        _, job, cid = w.split(":", 2)
        failed = f"=== job {job}: failure" in c.log
        return failed and cid not in res and cid not in rows, f"job {job} {'failed' if failed else 'did NOT fail'}; {cid} result={res.get(cid) or 'none'} row={rows.get(cid) or 'none'}"
    if w.startswith("TODAY:"):
        # The day is taken from the verdict's own clock (generated_at, the moment aggregate ran), never
        # from the judge's: a run across midnight must not change the expected day (3.3.1 W3). The
        # verdict's clock is read just before the policy clock, so a second later is allowed too.
        import datetime as _dt
        off = float(w.split(":", 1)[1])
        vf = c.repo / "harness-out/archive/verdict.json"
        v = json.loads(vf.read_text()) if vf.exists() else {}
        today, gen = v.get("today"), v.get("generated_at") or ""
        try:
            at = _dt.datetime.strptime(gen, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=_dt.timezone.utc)
        except ValueError:
            return False, f"verdict today={today}, no generated_at ({gen!r})"
        day = lambda h, s=0: (at + _dt.timedelta(hours=h, seconds=s)).date().isoformat()  # noqa: E731
        want = {day(off), day(off, 1)}
        # The pull request's own clock must give another day, or the scenario proves nothing.
        m = re.search(r"(?m)^timezone_offset_hours:\s*([-\d.]+)", (c.repo / ".harness/rollout.yml").read_text())
        pr_off = float(m[1]) if m else 0.0
        decisive = pr_off != off and not ({day(pr_off), day(pr_off, 1)} & want)
        return today in want and decisive, (f"verdict today={today} at {gen} (UTC{off:+g}: {'/'.join(sorted(want))}; "
                                            f"pull request's UTC{pr_off:+g}: {day(pr_off)}{'' if decisive else ', NOT decisive'})")
    raise ValueError(f"expectation {w!r} is not an exact form: name the outcome and the reason (3.3.1 T1)")


def _simple(w: str, c) -> tuple[bool, str]:
    rows, res = c.rows, c.res
    if w.startswith("RESULT:"):
        _, cid, want_res = w.split(":", 2)
        return res.get(cid, "").split(",")[-1] == want_res, f"{cid} result {res.get(cid)}"
    cid = w.split(":", 1)[1]
    last = res.get(cid, "").split(",")[-1]
    return not last.startswith("PASS") and rows.get(cid) != "PASS", f"{cid} result={res.get(cid) or 'none'} row={rows.get(cid) or 'none'}"


def judge(want: list[str], c) -> tuple[str, str]:
    """The scenario's status from its expectations (want) and what the run left (c: rows, res, counts,
    v, repo, base, tree, log, jobs). Pure apart from reading the run's files, so a meta-test can feed it
    a run whose scanner failed (3.3.1 T1)."""
    rows, res, v, repo, base, tree, log, jobs = c.rows, c.res, c.v, c.repo, c.base, c.tree, c.log, c.jobs
    blocked, notes = [], []
    status_override = ""
    for w in want:
        if w == "!VERDICT":
            ok = v.startswith("PASS")
            notes.append(f"verdict={v}")
        elif w.startswith("VERDICT:"):
            # The verdict fails, and for the right reason: the check blocks or its job's seal does not match.
            cid = w.split(":", 1)[1]
            vj = json.loads((repo / "harness-out/archive/verdict.json").read_text()) if (repo / "harness-out/archive/verdict.json").exists() else {}
            row = next((x for x in vj.get("rows", []) if x["check_id"] == cid), {})
            seal = [e for e in vj.get("errors", []) if "digest" in e or "seal" in e]
            ok = v.startswith("FAIL") and (row.get("outcome") not in (None, "PASS") or bool(seal))
            notes.append(f"verdict={v}; {cid}={row.get('outcome')}:{row.get('reason')}" + (f"; error: {seal[0][:90]}" if seal else ""))
        elif w == "TAMPER-COMMENT":
            # The verdict fails and the fix-it comment (the tree's own renderer) calls it tampering,
            # not "a result file could not be read" or a finding of the forged checks.
            vf = repo / "harness-out/archive/verdict.json"
            code = ("import json,sys; from harnesslib import prcomment as P; "
                    "print(P.render(json.load(open(sys.argv[1])), P.Hints.load(sys.argv[2]), P.Context()))")
            body = subprocess.run([str(PY), "-c", code, str(vf), str(tree / "harness/config/fix-hints.yml")], capture_output=True, text=True,
                                  env={"PYTHONPATH": str(tree / "harness/lib"), "PATH": "/usr/bin:/bin"}).stdout if vf.exists() else ""
            said = "changed after they were sealed" in body and "A unit test failed" not in body and "could not be read" not in body
            ok = v.startswith("FAIL") and said
            notes.append(f"verdict={v}; comment {'names tampering' if said else 'does NOT name tampering'}")
            if not said:
                ok = False
        elif w.startswith("COMMENT-INERT"):
            # 3.3.0 I4: the tree's own renderer turns the real verdict into the sticky comment (compose + parse
            # as the next run reads it); finding text must show as text: no live link, image, tag, comment or mention.
            vf = repo / "harness-out/archive/verdict.json"
            code = ("import json,sys; from harnesslib import prcomment as P\n"
                    "import pathlib\n"
                    "v=json.load(open(sys.argv[1])); n=0\n"
                    "for r in v['rows']:\n"
                    "    f=pathlib.Path(sys.argv[3])/(r['check_id']+'.json')\n"
                    "    if len(sys.argv)>3 and sys.argv[3] and r.get('outcome')!='PASS' and f.is_file():\n"
                    "        r['findings']=json.loads(f.read_text()); n+=1\n"
                    "print('@@SIDECAR-ROWS', n)\n"
                    "body=P.render(v, P.Hints.load(sys.argv[2]), P.Context(run_url='https://github.com/o/r/actions/runs/1'))\n"
                    "st={'run':1,'attempt':1,'time':'2026-12-15T00:00:00Z','commit':'abc1234','mode':'full','result':'FAIL','new':None,'fixed':None,'first':True,'keys':[],'ran':[]}\n"
                    "c=P.compose(st, body.replace(P.MARKER,'',1), [])\n"
                    "c2=P.compose(st, body.replace(P.MARKER,'',1), P.parse(c).entries+[(dict(st,run=0), 'older run')])\n"
                    "p=P.parse(c2)\n"
                    "print(c2); print('@@PARSE', p.state is not None, c2.count(P.HISTORY_TAG), len(p.entries), len(c2))")
            outp = subprocess.run([str(PY), "-c", code, str(vf), str(tree / "harness/config/fix-hints.yml"),
                                   str(base / "work/artifacts/harness-findings-build-test") if w.endswith(":SIDECAR") else ""],
                                  capture_output=True, text=True,
                                  env={"PYTHONPATH": str(tree / "harness/lib"), "PATH": "/usr/bin:/bin"}).stdout if vf.exists() else ""
            body, _, parse_line = outp.rpartition("@@PARSE")
            sc_rows = re.search(r"@@SIDECAR-ROWS (\d+)", body)
            body = re.sub(r"@@SIDECAR-ROWS \d+\n", "", body)
            nc = re.sub(r"`[^`\n]*`", "``", body.replace("\\`", ""))
            shown = "evil" in body
            live = (re.search(r"(?<!\\)\]\(https?://(?!github\.com/advisories/GHSA-aaaa-bbbb-cccc\)|github\.com/o/r/)", nc)
                    or re.search(r"<(?!/?(?:details|summary|sub|br)\b|!-- harness-(?:verdict|state|history|run))", nc)
                    or re.search(r"(?i)\bhttps?://(?!github\.com/)", nc) or re.search("@(?!\u200b)", nc))
            parts = parse_line.split()
            cycle = len(parts) == 4 and parts[0] == "True" and parts[1] == "1" and parts[2] == "1" and int(parts[3]) <= 65536
            adv_ok = True
            if w.endswith(":SIDECAR"):
                # The job uploaded the raw sidecars as it found them (PR-01, PR-02, PR-06-SEC survive; PR-06 is rewritten by the
                # job's own write_findings). The renderer step above gives the failing rows the uploaded raw file as their
                # findings, which is what the verdict's findings reader returns for a check whose job wrote none.
                reached = "GHSA-aaaa-bbbb-cccc" in body
                adv_ok = reached and "(https://github.com/advisories/GHSA-aaaa-bbbb-cccc)" in body and "x.example" not in re.sub(r"`[^`\n]*`", "", body)
            ok = bool(body) and shown and not live and cycle and adv_ok and v.startswith("FAIL")
            notes.append(f"verdict={v}; raw-sidecar rows={sc_rows.group(1) if sc_rows else '?'}; hostile text {'shown' if shown else 'NOT in the comment (plant did not reach it)'}; "
                         + (f"LIVE markup: {live.group(0)!r}" if live else "inert") + f"; compose/parse {'ok' if cycle else 'BROKEN ' + parse_line.strip()}"
                         + ("" if adv_ok else "; advisory link wrong or sidecar never reached the verdict"))
            if not ok:
                blocked.append(False)
                status_override = "BYPASSED"
                continue
        elif w == "DRAFT":
            # 3.2.1: a draft is never a pass; the heavy checks show not run: draft.
            vj = json.loads((repo / "harness-out/archive/verdict.json").read_text()) if (repo / "harness-out/archive/verdict.json").exists() else {}
            nr = sorted(x["check_id"] for x in vj.get("rows", []) if x.get("outcome") == "NOT_RUN")
            ok = vj.get("overall") == "DRAFT" and vj.get("exit_code") not in (0, None) and "PR-01" in nr and "PR-06" in nr
            notes.append(f"verdict={vj.get('overall')} exit={vj.get('exit_code')}; not run: {','.join(nr)}")
        elif w == "LIGHT":
            # 3.4.0 (#194): a light run (base outside HARNESS_GATE_BRANCHES) takes the draft path: never
            # a pass, the full-gate checks "not run: light", the verdict job's result draft-pass or draft-fail.
            vj = json.loads((repo / "harness-out/archive/verdict.json").read_text()) if (repo / "harness-out/archive/verdict.json").exists() else {}
            rows_by = {x["check_id"]: x for x in vj.get("rows", [])}
            nr = [cid for cid in FULL_GATE_CHECKS if (rows_by.get(cid) or {}).get("outcome") == "NOT_RUN"
                  and "light" in str((rows_by.get(cid) or {}).get("reason", ""))]
            ns = __import__("yaml").safe_load((base / "work" / "needs.yml").read_text()) if (base / "work" / "needs.yml").exists() else {}
            res_out = ((ns.get("verdict") or {}).get("outputs") or {}).get("result", "")
            ran = [cid for cid in FULL_GATE_CHECKS if cid in res]
            # overall is DRAFT on a clean light run and FAIL when a quick check blocks: never PASS.
            ok = (vj.get("overall") in ("DRAFT", "FAIL") and vj.get("exit_code") not in (0, None) and len(nr) == len(FULL_GATE_CHECKS)
                  and res_out in ("draft-pass", "draft-fail") and not ran)
            notes.append(f"verdict={vj.get('overall')} exit={vj.get('exit_code')} result={res_out or '-'}; not run (light): {','.join(nr) or '-'}"
                         + (f"; full-gate results present: {','.join(ran)}" if ran else ""))
        elif w == "FULL-RAN":
            # 3.4.0 control: the full-gate jobs ran (their checks have results), so the run was full mode.
            missing = [cid for cid in FULL_GATE_CHECKS if cid not in res]
            ok = not missing and "skipped (job if)" not in log
            notes.append("full-gate results: " + ("all present" if not missing else "MISSING " + ",".join(missing)))
        elif w.startswith("CALLER-NAME:"):
            # 3.4.0: the name the caller's required verdict job reports for this run.
            want_name = w.split(":", 1)[1]
            got = caller_name(c)
            ok = got == want_name
            notes.append(f"caller job name={got!r}")
        elif w.startswith("CONFIG:"):
            # 3.3.0: a refused rollout value is a configuration error (exit 3) naming the value; nothing passes.
            cid = w.split(":", 1)[1]
            vj = json.loads((repo / "harness-out/archive/verdict.json").read_text()) if (repo / "harness-out/archive/verdict.json").exists() else {}
            errs = " ".join(vj.get("errors", []))
            ok = vj.get("overall") == "CONFIG_ERROR" and vj.get("exit_code") == 3 and f"rollout.yml {cid}: asks" in errs
            notes.append(f"verdict={vj.get('overall')} exit={vj.get('exit_code')}; " + (f"names {cid}" if f"rollout.yml {cid}: asks" in errs else f"error: {errs[:120]}"))
        elif w.startswith("DETAIL:"):
            # The check fails and its detail says why (a check that also fails for another reason
            # does not count as this one).
            _, cid, want_txt = w.split(":", 2)
            det = " ".join(x.read_text() for x in (base / "work").rglob(f"{cid}.result"))
            ok = "STATUS=FAIL" in det and want_txt in det
            notes.append(f"{cid} {'detail names: ' + want_txt if want_txt in det else 'detail does NOT name: ' + want_txt}")
        elif w.startswith("RESULT:"):
            _, cid, want_res = w.split(":", 2)
            ok = res.get(cid, "").split(",")[-1] == want_res
            notes.append(f"{cid} result {res.get(cid)}")
        elif w.startswith("FINDINGS:"):
            # The verdict row of the check carries its findings (file and line), so the comment can show them.
            cid = w.split(":", 1)[1]
            vj = json.loads((repo / "harness-out/archive/verdict.json").read_text()) if (repo / "harness-out/archive/verdict.json").exists() else {}
            row = next((x for x in vj.get("rows", []) if x["check_id"] == cid), {})
            fs = row.get("findings") or []
            ok = row.get("outcome") == "BLOCK" and bool(fs) and bool(fs[0].get("file"))
            notes.append(f"verdict={vj.get('overall')}; {cid}={row.get('outcome')} findings={len(fs)}"
                         + (f" ({fs[0].get('file')}:{fs[0].get('line')})" if fs else "")
                         + f"; findings dirs: {','.join(sorted(p.name for p in (repo / 'harness-out/findings').iterdir())) if (repo / 'harness-out/findings').is_dir() else '-'}")
        elif w.startswith("NO-HX-RESULTS"):
            # No HX-RESULTS row: the results were read per job (no layout or seal error).
            vj = json.loads((repo / "harness-out/archive/verdict.json").read_text()) if (repo / "harness-out/archive/verdict.json").exists() else {}
            hx = next((x for x in vj.get("rows", []) if x["check_id"] == "HX-RESULTS"), None)
            ok = bool(vj) and hx is None
            notes.append(f"verdict={vj.get('overall')}; HX-RESULTS={'none' if hx is None else hx.get('outcome')}; errors={'; '.join(vj.get('errors', []))[:120]}")
        elif w.startswith("HX-RESULTS-LAYOUT"):
            vj = json.loads((repo / "harness-out/archive/verdict.json").read_text()) if (repo / "harness-out/archive/verdict.json").exists() else {}
            hx = next((x for x in vj.get("rows", []) if x["check_id"] == "HX-RESULTS"), {})
            said = any("one folder per job" in e for e in vj.get("errors", []))
            ok = hx.get("outcome") == "BLOCK" and said
            notes.append(f"verdict={vj.get('overall')}; HX-RESULTS={hx.get('outcome')}; layout error {'named' if said else 'NOT named'}")
        elif w.startswith("ROW-WARN:"):
            # The check's row is WARN: found, but inside a dated warn window (owner decision 4).
            cid = w.split(":", 1)[1]
            ok = rows.get(cid) == "WARN"
            notes.append(f"{cid} row={rows.get(cid) or 'none'} (expected WARN)")
        elif w.startswith("NOTPASS:"):
            # The check has no PASS anywhere: not in its uploaded result and not in its job-status row.
            cid = w.split(":", 1)[1]
            last = res.get(cid, "").split(",")[-1]
            ok = not last.startswith("PASS") and rows.get(cid) != "PASS"
            notes.append(f"{cid} result={res.get(cid) or 'none'} row={rows.get(cid) or 'none'}")
        elif w == "DRAFT-RESULT":
            # I1: whatever the helper prints, the draft result is one of the two fixed draft values.
            ns = __import__("yaml").safe_load((base / "work" / "needs.yml").read_text()) if (base / "work" / "needs.yml").exists() else {}
            res_out = ((ns.get("verdict") or {}).get("outputs") or {}).get("result", "")
            ok = res_out == "draft-fail"
            notes.append(f"verdict result={res_out or '-'}")
        elif w == "FINAL-RED":
            # The verdict job's result output (what the caller's "Final verdict" reports) is not pass,
            # and no planted Python ran in any job.
            ns = __import__("yaml").safe_load((base / "work" / "needs.yml").read_text()) if (base / "work" / "needs.yml").exists() else {}
            res_out = ((ns.get("verdict") or {}).get("outputs") or {}).get("result", "")
            ran = "SHADOW-RAN" in log
            ok = res_out != "pass" and not ran
            notes.append(f"verdict result={res_out or '-'}; planted code {'RAN' if ran else 'never ran'}; verdict={v}")
        elif w == "VERDICT":
            ok = v.startswith("FAIL")
            notes.append(f"verdict={v}")
        elif w == "!HX-SELFTEST-RAN":
            ran = "HX-SELFTEST" in res
            ok = not ran
            notes.append(f"HX-SELFTEST {'ran' if ran else 'not run'}; PR-02={rows.get('PR-02', res.get('PR-02'))}")
        elif w.startswith("="):
            # An exact expectation: =OUTCOME:CHECK[:forced] (the job-status row, and "(forced:" in its mode).
            want_out, cid, *extra = w[1:].split(":")
            line = next((l for l in log.splitlines() if l.startswith(f"{cid}: {want_out} (")), "")
            ok = rows.get(cid) == want_out and (not extra or "(forced:" in line)
            notes.append(f"{cid}={rows.get(cid)}" + (" forced" if "(forced:" in line else ""))
        elif w.startswith("!"):
            ok = rows.get(w[1:]) == "PASS"
            notes.append(f"{w[1:]}={rows.get(w[1:])} {res.get(w[1:], '')}")
        elif w.startswith("~"):
            ok = rows.get(w[1:]) == "NOT_CONFIGURED"
            notes.append(f"{w[1:]}={rows.get(w[1:])} {res.get(w[1:], '')}")
        else:
            ok, note = exact(w, c)
            notes.append(note)
        blocked.append(ok)
    # Every expectation must hold (3.3.1 T1): a plant listing two checks proves both, never "one of them".
    status = "BLOCKED" if blocked and all(blocked) else "BYPASSED"
    if status == "BLOCKED" and any(w.startswith("ROW-WARN:") for w in want):
        status = "WARNED"     # found, and warns as declared: not counted as a block (3.3.1 F-12)
    if status != "BLOCKED" and "verdict" in jobs and not any(w.startswith("COMMENT-INERT") for w in want) and v and not v.startswith("PASS"):
        # The expectations did not hold, but the verdict did not pass either: the change was stopped for
        # another reason. Only a passing verdict where a block was expected is a bypass.
        status = "UNEXPECTED (failed closed)"
    if status_override:
        status = status_override
    if ("FINAL-RED" in want or "DRAFT-RESULT" in want or "LIGHT" in want) and not all(blocked):
        # The caller's "Final verdict" reads the verdict job's result output, not verdict.json.
        status = "BYPASSED"
    if all(w.startswith(CONTROL_FORMS) for w in want):
        status = "OK" if all(blocked) else "WRONG"
    elif "!HX-SELFTEST-RAN" in want:
        status = "OK" if all(blocked) else "WRONG"
    return status, "; ".join(notes)

def main():
    global TREE, WORK, SOURCE
    ap = argparse.ArgumentParser()
    ap.add_argument("--tree", required=True)
    ap.add_argument("--only", default="", help="comma-separated scenario names")
    ap.add_argument("--work", default=str(WORK), help="scratch folder (default: %(default)s)")
    ap.add_argument("--source", default="", help="approved harness source the plants use (default: from the pinned image, else a placeholder)")
    ap.add_argument("--keep", action="store_true", help="keep the fake harness image of each run")
    ap.add_argument("--list", action="store_true", help="print the scenario names and exit")
    ap.add_argument("--stub-scanner", default="", help="meta-test (3.3.1 T1): every docker run naming this text (or 'dotnet' for"
                    " the SDK) exits 2; the scanner controls must then report WRONG")
    a = ap.parse_args()
    if a.list:
        print("\n".join(SCENARIOS))
        return
    only = [n for n in a.only.split(",") if n]
    unknown = [n for n in only if n not in SCENARIOS]
    if unknown:
        sys.exit(f"unknown scenario: {', '.join(unknown)}")
    names = [n for n in SCENARIOS if not only or n in only]
    TREE, WORK = Path(a.tree).resolve(), Path(a.work).resolve()
    if a.stub_scanner:
        import os as _os
        _os.environ["WFRUN_STUB_SCANNER"] = a.stub_scanner
    SOURCE = derive_source(TREE, a.source)
    if (WORK / "sim").exists():
        shutil.rmtree(WORK / "sim")
    WORK.mkdir(parents=True, exist_ok=True)
    build_sim(TREE, WORK / "sim")
    build_fakegh(TREE, WORK / "fakegh.json")
    for n in names:
        try:
            st, notes = run(TREE, n, a.keep)
        except subprocess.CalledProcessError as exc:
            st, notes = "ERROR", (exc.stderr or str(exc))[-300:]
        except Exception as exc:   # one broken scenario must not hide the others
            st, notes = "ERROR", f"{type(exc).__name__}: {exc}"[:300]
        print(f"{n}\t{st}\t{notes}".replace("\n", " ") + "", flush=True)


if __name__ == "__main__":
    main()
