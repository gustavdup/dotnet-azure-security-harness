"""4.0.0 group N3: the SBOM per build (row 26, harnesslib.sbom) and the PR-11 licence scan from it
(row 4, harnesslib.licences, config/licences.yml). Offline: synthetic repos and NuGet packages folders."""
from __future__ import annotations

import json
import os
import subprocess
import sys
from datetime import date, datetime, timezone
from pathlib import Path

import pytest
import yaml

from harnesslib import licences as L
from harnesslib import policy, result, sbom
from harnesslib.app import App

HARNESS = Path(__file__).resolve().parents[1]
TODAY = date(2026, 12, 22)
NOW = datetime(2026, 12, 22, 3, 0, tzinfo=timezone.utc)
POL = L.load_policy()


# --------------------------------------------------------------------------- synthetic repos


def nuspec(name, version, licence=None, kind="expression", url=None) -> str:
    lic = f'<license type="{kind}">{licence}</license>' if licence else ""
    u = f"<licenseUrl>{url}</licenseUrl>" if url else ""
    return (f'<?xml version="1.0" encoding="utf-8"?><package xmlns="http://schemas.microsoft.com/packaging/2013/05/nuspec.xsd">'
            f"<metadata><id>{name}</id><version>{version}</version>{lic}{u}</metadata></package>")


def nuget_repo(tmp_path, packages: dict, project="src/App/App.csproj", test=False, pkgdir=None):
    """packages: name -> (version, nuspec text or None). Writes a packages.lock.json and the nuspecs."""
    root = tmp_path / "repo"
    pkgdir = pkgdir or tmp_path / "nuget"
    deps = {}
    for name, (version, spec) in packages.items():
        deps[name] = {"type": "Direct", "requested": f"[{version}, )", "resolved": version, "contentHash": "x"}
        if spec is not None:
            d = pkgdir / name.lower() / version.lower()
            d.mkdir(parents=True, exist_ok=True)
            (d / f"{name.lower()}.nuspec").write_text(spec)
    if test:
        deps["Microsoft.NET.Test.Sdk"] = {"type": "Direct", "resolved": "17.14.2"}
        d = pkgdir / "microsoft.net.test.sdk" / "17.14.2"
        d.mkdir(parents=True, exist_ok=True)
        (d / "microsoft.net.test.sdk.nuspec").write_text(nuspec("Microsoft.NET.Test.Sdk", "17.14.2", "MIT"))
    proj = root / project
    proj.parent.mkdir(parents=True, exist_ok=True)
    proj.write_text("<Project Sdk=\"Microsoft.NET.Sdk\"/>")
    (proj.parent / "packages.lock.json").write_text(json.dumps({"version": 1, "dependencies": {"net10.0": deps}}))
    return root, [str(pkgdir)]


def npm_repo(root: Path, packages: dict, folder="web"):
    """packages: name -> dict(version, license, dev). A lock file version 3."""
    entries = {"": {"name": "web", "version": "1.0.0"}}
    for name, e in packages.items():
        entries[f"node_modules/{name}"] = {k: v for k, v in e.items()}
    d = root / folder
    d.mkdir(parents=True, exist_ok=True)
    (d / "package.json").write_text(json.dumps({"name": "web", "version": "1.0.0", "license": "UNLICENSED"}))
    (d / "package-lock.json").write_text(json.dumps({"name": "web", "lockfileVersion": 3, "packages": entries}))
    return root


def sup_file(root: Path, **over) -> Path:
    e = {"id": "LIC-1", "check": "PR-11", "finding": "nuget:Synth.Gpl", "reason": "test", "owner": "[Dev lead]",
         "approved_by": "[Security owner]", "severity": "medium", "created": "2026-12-20", "expires": "2027-01-20"}
    e.update(over)
    f = root / ".harness" / "suppressions.yml"
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text(yaml.safe_dump({"suppressions": [e]}))
    return f


def run(root, dirs=None, sup=None, out=None):
    return L.run(root, None, sup, TODAY, packages_dirs=dirs, sbom_out=out)


# --------------------------------------------------------------------------- the policy file


def test_shipped_policy_loads_and_its_lists_do_not_overlap():
    for a, b in (("allowed", "copyleft"), ("allowed", "denied"), ("copyleft", "denied")):
        assert not {x.lower() for x in getattr(POL, a)} & {x.lower() for x in getattr(POL, b)}
    assert POL.findings == {"denied": "new", "copyleft": "new", "unknown": "backlog"}
    assert all(not k.startswith(("http", "https")) for k in POL.urls)


@pytest.mark.parametrize("text,err", [
    ("version: 2\n", "version must be 1"),
    ("version: 1\nallowed: MIT\n", "allowed must be a list"),
    ("version: 1\nfindings: {unknown: block}\n", "findings maps"),
    ("version: 1\nfindings: {denied: backlog}\n", "always a new finding"),
    ("version: 1\nextra: 1\n", "unknown keys"),
    ("version: 1\nurls: [a]\n", "urls maps"),
])
def test_policy_file_errors_are_configuration_errors(tmp_path, text, err):
    f = tmp_path / "licences.yml"
    f.write_text(text)
    with pytest.raises(policy.PolicyError, match=err):
        L.load_policy(f)


def test_policy_is_central_only_a_repo_copy_is_never_read(tmp_path, monkeypatch):
    root = tmp_path / "repo"
    (root / ".harness").mkdir(parents=True)
    (root / ".harness" / "licences.yml").write_text("version: 1\nallowed: ['*']\n")
    monkeypatch.setenv("HARNESS_REPO_ROOT", str(root))
    monkeypatch.setenv("HARNESS_SETTINGS_DIR", str(root / ".harness"))
    assert L.classify("AGPL-3.0-only", L.load_policy()) == "denied"


# --------------------------------------------------------------------------- expressions


@pytest.mark.parametrize("expr,kind", [
    ("MIT", "allowed"), ("mit", "allowed"), ("Apache-2.0", "allowed"),
    ("GPL-3.0-only", "copyleft"), ("GPL-2.0+", "copyleft"), ("LGPL-2.1-or-later", "copyleft"), ("MPL-2.0", "copyleft"),
    ("AGPL-3.0-only", "denied"), ("agpl-3.0-or-later", "denied"), ("SSPL-1.0", "denied"), ("BUSL-1.1", "denied"),
    ("CC-BY-NC-4.0", "denied"),
    ("MIT OR GPL-3.0-only", "allowed"), ("GPL-3.0-only OR MIT", "allowed"),
    ("MIT AND GPL-3.0-only", "copyleft"), ("(MIT OR Apache-2.0) AND AGPL-3.0-only", "denied"),
    ("MIT AND (Apache-2.0 OR GPL-2.0-only)", "allowed"),
    ("GPL-2.0-only WITH Classpath-exception-2.0", "copyleft"), ("Apache-2.0 WITH LLVM-exception", "allowed"),
    ("LicenseRef-proprietary", "unknown"), ("SEE LICENSE IN LICENSE.md", "unknown"), ("UNLICENSED", "unknown"),
    ("", "unknown"), ("MIT OR", "unknown"), ("(MIT", "unknown"), ("MIT WITH", "unknown"), ("MIT; rm -rf /", "unknown"),
    ("Foo-1.0 OR GPL-3.0-only", "unknown"), ("Foo-1.0 AND MIT", "unknown"),
])
def test_classify(expr, kind):
    assert L.classify(expr, POL) == kind


# --------------------------------------------------------------------------- the SBOM


def test_sbom_is_cyclonedx_with_purls_scopes_and_licences(tmp_path):
    root, dirs = nuget_repo(tmp_path, {"Synth.Core": ("1.2.0", nuspec("Synth.Core", "1.2.0", "MIT")),
                                       "Synth.Old": ("2.0.0", nuspec("Synth.Old", "2.0.0", url="https://licenses.nuget.org/Apache-2.0"))})
    npm_repo(root, {"@synth/ui": {"version": "3.1.0", "license": "ISC"},
                    "synth-build": {"version": "0.4.0", "license": "MIT", "dev": True}})
    bom = sbom.build(root, None, packages_dirs=dirs, now=NOW)
    assert bom["bomFormat"] == "CycloneDX" and bom["specVersion"] == "1.6" and bom["version"] == 1
    assert bom["serialNumber"].startswith("urn:uuid:") and bom["metadata"]["timestamp"] == "2026-12-22T03:00:00Z"
    by = {c["purl"]: c for c in bom["components"]}
    assert set(by) == {"pkg:nuget/Synth.Core@1.2.0", "pkg:nuget/Synth.Old@2.0.0", "pkg:npm/%40synth/ui@3.1.0",
                       "pkg:npm/synth-build@0.4.0"}
    assert by["pkg:nuget/Synth.Core@1.2.0"]["licenses"] == [{"expression": "MIT"}]
    assert by["pkg:nuget/Synth.Old@2.0.0"]["licenses"] == [{"expression": "Apache-2.0"}]
    assert by["pkg:npm/synth-build@0.4.0"]["scope"] == "optional"
    assert by["pkg:npm/%40synth/ui@3.1.0"]["scope"] == "required"
    assert sbom.prop(by["pkg:nuget/Synth.Core@1.2.0"], sbom.PROP_FOUND_IN) == "src/App/packages.lock.json"
    # deterministic: the same input gives the same document (and serial number)
    assert sbom.build(root, None, packages_dirs=dirs, now=NOW) == bom


def test_sbom_root_package_and_workspace_links_are_not_components(tmp_path):
    root = tmp_path / "r"
    npm_repo(root, {"pkg-a": {"version": "1.0.0", "license": "MIT"}})
    lock = root / "web" / "package-lock.json"
    data = json.loads(lock.read_text())
    data["packages"]["node_modules/own-lib"] = {"resolved": "libs/own", "link": True}
    data["packages"]["libs/own"] = {"name": "own-lib", "version": "0.1.0", "license": "GPL-3.0-only"}
    lock.write_text(json.dumps(data))
    names = [c["name"] for c in sbom.build(root, None, now=NOW)["components"]]
    assert names == ["pkg-a"]


def test_sbom_nuget_licence_file_and_unknown_url_are_recorded_not_guessed(tmp_path):
    root, dirs = nuget_repo(tmp_path, {
        "Synth.File": ("1.0.0", nuspec("Synth.File", "1.0.0", "LICENSE.txt", kind="file")),
        "Synth.Url": ("1.0.0", nuspec("Synth.Url", "1.0.0", url="https://example.invalid/licence")),
        "Synth.None": ("1.0.0", nuspec("Synth.None", "1.0.0")),
        "Synth.Missing": ("1.0.0", None)})
    by = {c["name"]: c for c in sbom.build(root, None, packages_dirs=dirs, now=NOW)["components"]}
    assert "licenses" not in by["Synth.File"] and "LICENSE.txt" in sbom.prop(by["Synth.File"], sbom.PROP_NOTE)
    assert by["Synth.Url"]["licenses"] == [{"license": {"name": "named by URL only", "url": "https://example.invalid/licence"}}]
    assert "licenses" not in by["Synth.None"]
    assert "not restored" in sbom.prop(by["Synth.Missing"], sbom.PROP_NOTE)


def test_sbom_reads_project_assets_and_its_package_folder(tmp_path):
    root = tmp_path / "repo"
    pkgdir = tmp_path / "pkgs"
    d = pkgdir / "synth.core" / "1.0.0"
    d.mkdir(parents=True)
    (d / "synth.core.nuspec").write_text(nuspec("Synth.Core", "1.0.0", "BSD-3-Clause"))
    obj = root / "src" / "App" / "obj"
    obj.mkdir(parents=True)
    (obj / "project.assets.json").write_text(json.dumps({
        "version": 3, "libraries": {"Synth.Core/1.0.0": {"type": "package"}, "Own.Lib/1.0.0": {"type": "project"}},
        "packageFolders": {str(pkgdir) + "/": {}}, "project": {"frameworks": {"net10.0": {"dependencies": {}}}}}))
    comps = sbom.build(root, None, now=NOW)["components"]
    assert [(c["name"], c["licenses"]) for c in comps] == [("Synth.Core", [{"expression": "BSD-3-Clause"}])]


def test_sbom_test_project_packages_are_optional_unless_shipped_too(tmp_path):
    root, dirs = nuget_repo(tmp_path, {"Synth.Gpl": ("1.0.0", nuspec("Synth.Gpl", "1.0.0", "GPL-3.0-only"))},
                            project="test/App.Tests/App.Tests.csproj", test=True)
    by = {c["name"]: c for c in sbom.build(root, None, packages_dirs=dirs, now=NOW)["components"]}
    assert by["Synth.Gpl"]["scope"] == "optional"
    nuget_repo(tmp_path, {"Synth.Gpl": ("1.0.0", nuspec("Synth.Gpl", "1.0.0", "GPL-3.0-only"))})
    by = {c["name"]: c for c in sbom.build(root, None, packages_dirs=dirs, now=NOW)["components"]}
    assert by["Synth.Gpl"]["scope"] == "required"


def test_sbom_lock_v1_and_yarn_read_licences_from_installed_packages_only(tmp_path):
    root = tmp_path / "r"
    v1 = root / "a"
    v1.mkdir(parents=True)
    (v1 / "package-lock.json").write_text(json.dumps({"lockfileVersion": 1, "dependencies": {
        "left": {"version": "1.0.0"}, "right": {"version": "2.0.0", "dev": True}}}))
    (v1 / "node_modules" / "left").mkdir(parents=True)
    (v1 / "node_modules" / "left" / "package.json").write_text(json.dumps({"license": "MIT"}))
    y = root / "b"
    y.mkdir()
    (y / "yarn.lock").write_text('# yarn lockfile v1\n\n"@synth/x@^1.0.0", "@synth/x@^1.1":\n  version "1.1.0"\n'
                                 '  resolved "https://registry.yarnpkg.com/x"\n\nplain@^2:\n  version "2.0.1"\n')
    (y / "node_modules" / "plain").mkdir(parents=True)
    (y / "node_modules" / "plain" / "package.json").write_text(json.dumps({"licenses": [{"type": "MIT"}, {"type": "GPL-2.0-only"}]}))
    by = {c["name"]: c for c in sbom.build(root, None, now=NOW)["components"]}
    assert by["left"]["licenses"] == [{"expression": "MIT"}] and "licenses" not in by["right"]
    assert by["right"]["scope"] == "optional"
    assert by["@synth/x"]["version"] == "1.1.0" and "licenses" not in by["@synth/x"]
    assert by["plain"]["licenses"] == [{"expression": "MIT OR GPL-2.0-only"}]


def test_sbom_yarn_berry_skips_workspaces(tmp_path):
    root = tmp_path / "r"
    root.mkdir()
    (root / "yarn.lock").write_text('__metadata:\n  version: 8\n\n"app@workspace:.":\n  version: 0.0.0-use.local\n\n'
                                    '"synth-lib@npm:^3.0.0":\n  version: 3.0.2\n  resolution: "synth-lib@npm:3.0.2"\n')
    assert [(c["name"], c["version"]) for c in sbom.build(root, None, now=NOW)["components"]] == [("synth-lib", "3.0.2")]


def test_sbom_skips_installed_and_build_output_folders(tmp_path):
    root = tmp_path / "r"
    npm_repo(root, {"pkg-a": {"version": "1.0.0", "license": "MIT"}}, folder="web/node_modules/inner")
    npm_repo(root, {"pkg-b": {"version": "1.0.0", "license": "MIT"}}, folder="src/App/bin/Release")
    assert sbom.build(root, None, now=NOW)["components"] == []


def test_sbom_unreadable_lock_is_an_error(tmp_path):
    root = tmp_path / "r"
    (root / "web").mkdir(parents=True)
    (root / "web" / "package-lock.json").write_text("{not json")
    with pytest.raises(sbom.SbomError, match="web/package-lock.json"):
        sbom.build(root, None)
    rep = run(root)
    assert (rep.status, rep.reason) == ("ERROR", "sbom_could_not_build")


def test_sbom_uses_app_root(tmp_path):
    root, dirs = nuget_repo(tmp_path, {"Synth.Core": ("1.0.0", nuspec("Synth.Core", "1.0.0", "MIT"))}, project="app/src/A/A.csproj")
    npm_repo(root, {"outside": {"version": "1.0.0", "license": "MIT"}}, folder="tools")
    app = App(root="app", solution="app/App.sln", global_json="", nuget_config="", infra_dir="")
    bom = sbom.build(root, app, packages_dirs=dirs, now=NOW)
    assert [c["name"] for c in bom["components"]] == ["Synth.Core"] and bom["metadata"]["component"]["name"] == "App"


# --------------------------------------------------------------------------- the scan


def test_clean_repo_passes_with_every_package_counted(tmp_path):
    root, dirs = nuget_repo(tmp_path, {"Synth.Core": ("1.0.0", nuspec("Synth.Core", "1.0.0", "MIT")),
                                       "Synth.Ms": ("4.0.0", nuspec("Synth.Ms", "4.0.0", url="http://go.microsoft.com/fwlink/?LinkId=329770"))})
    npm_repo(root, {"pkg-a": {"version": "1.0.0", "license": "(MIT OR Apache-2.0)"}})
    out = tmp_path / "sbom" / "sbom.cdx.json"
    rep = run(root, dirs, out=out)
    assert (rep.status, rep.reason, rep.packages, rep.new, rep.backlog) == ("PASS", "ok", 3, 0, 0)
    assert json.loads(out.read_text())["bomFormat"] == "CycloneDX"
    r = L.write(rep, tmp_path / "results", tmp_path / "findings")
    assert (r.status, r.passed, r.total) == ("PASS", 3, 3)


@pytest.mark.parametrize("licence,reason,new,backlog", [
    ("AGPL-3.0-only", "licence_denied", 1, 0),
    ("GPL-3.0-or-later", "licence_copyleft", 1, 0),
    ("LicenseRef-vendor-eula", "licence_unknown", 0, 1),
])
def test_nuget_findings_by_kind(tmp_path, licence, reason, new, backlog):
    root, dirs = nuget_repo(tmp_path, {"Synth.X": ("1.0.0", nuspec("Synth.X", "1.0.0", licence))})
    rep = run(root, dirs)
    assert (rep.status, rep.reason, rep.new, rep.backlog) == ("FAIL", reason, new, backlog)
    assert "nuget:Synth.X@1.0.0" in rep.detail and licence in rep.detail


def test_build_only_findings_are_backlog(tmp_path):
    root = npm_repo(tmp_path / "r", {"synth-tool": {"version": "1.0.0", "license": "AGPL-3.0-only", "dev": True}})
    rep = run(root)
    assert (rep.status, rep.reason, rep.new, rep.backlog) == ("FAIL", "licence_denied", 0, 1)
    assert "build-only" in rep.detail
    root, dirs = nuget_repo(tmp_path, {"Synth.Gpl": ("1.0.0", nuspec("Synth.Gpl", "1.0.0", "GPL-3.0-only"))},
                            project="test/T/T.csproj", test=True)
    rep = run(root, dirs)
    assert (rep.new, rep.backlog) == (0, 1)


def test_unknown_urls_files_and_missing_licences_are_backlog(tmp_path):
    root, dirs = nuget_repo(tmp_path, {
        "Synth.File": ("1.0.0", nuspec("Synth.File", "1.0.0", "LICENSE.txt", kind="file")),
        "Synth.Url": ("1.0.0", nuspec("Synth.Url", "1.0.0", url="https://example.invalid/eula")),
        "Synth.Gnu": ("1.0.0", nuspec("Synth.Gnu", "1.0.0", url="https://www.gnu.org/licenses/gpl-3.0.html")),
        "Synth.None": ("1.0.0", nuspec("Synth.None", "1.0.0"))})
    rep = run(root, dirs)
    kinds = {f.package: (f.kind, f.blocks) for f in rep.findings}
    assert kinds == {"nuget:Synth.File": ("unknown", False), "nuget:Synth.Url": ("unknown", False),
                     "nuget:Synth.Gnu": ("copyleft", True), "nuget:Synth.None": ("unknown", False)}
    assert rep.reason == "licence_copyleft"


def test_npm_old_style_licence_object_is_read(tmp_path):
    root = npm_repo(tmp_path / "r", {"synth-old": {"version": "1.0.0", "license": {"type": "GPL-2.0"}}})
    rep = run(root)
    assert (rep.reason, rep.new) == ("licence_copyleft", 1)


def test_nothing_to_scan_is_not_configured(tmp_path):
    (tmp_path / "r").mkdir()
    rep = run(tmp_path / "r")
    assert (rep.status, rep.reason) == ("NOT_RUN", "not_configured")
    r = L.write(rep, tmp_path / "results", None)
    assert r.not_configured


def test_not_restored_is_an_error_never_a_pass(tmp_path):
    root, dirs = nuget_repo(tmp_path, {"Synth.A": ("1.0.0", None), "Synth.B": ("1.0.0", None)})
    rep = run(root, dirs)
    assert (rep.status, rep.reason) == ("ERROR", "packages_not_restored")
    assert L.write(rep, tmp_path / "res", None).status == "ERROR"


def test_some_packages_not_restored_are_unknown(tmp_path):
    root, dirs = nuget_repo(tmp_path, {"Synth.A": ("1.0.0", nuspec("Synth.A", "1.0.0", "MIT")), "Synth.B": ("1.0.0", None)})
    rep = run(root, dirs)
    assert (rep.status, rep.reason, rep.backlog) == ("FAIL", "licence_unknown", 1)
    assert "not in the packages folder" in rep.detail


# --------------------------------------------------------------------------- suppressions


def _gpl(tmp_path):
    return nuget_repo(tmp_path, {"Synth.Gpl": ("1.0.0", nuspec("Synth.Gpl", "1.0.0", "GPL-3.0-only"))})


def test_suppression_applies_by_package_and_by_version(tmp_path):
    root, dirs = _gpl(tmp_path)
    rep = run(root, dirs, sup=sup_file(root))
    assert (rep.status, len(rep.suppressed)) == ("PASS", 1) and "by exception" in rep.detail
    rep = run(root, dirs, sup=sup_file(root, finding="nuget:synth.gpl@1.0.0"))
    assert rep.status == "PASS"
    rep = run(root, dirs, sup=sup_file(root, finding="nuget:Synth.Gpl@2.0.0"))
    assert rep.status == "FAIL"


@pytest.mark.parametrize("over,msg", [
    ({"expires": "2026-12-21", "created": "2026-12-01"}, "expired"),
    ({"approved_by": "[Dev lead]"}, "approver must not be the owner"),
    ({"created": "2026-12-30"}, "in the future"),
    ({"expires": "2027-06-01"}, "at most 90 days"),
    ({"finding": "Synth.Gpl"}, "nuget:<id> or npm:<name>"),
    ({"approved_by": ""}, "missing approved_by"),
    ({"severity": "urgent"}, "severity must be one of"),
])
def test_invalid_suppressions_are_new_findings_and_never_applied(tmp_path, over, msg):
    root, dirs = _gpl(tmp_path)
    rep = run(root, dirs, sup=sup_file(root, **over))
    assert rep.status == "FAIL" and rep.new == 2 and msg in rep.detail


def test_understated_suppression_is_not_applied(tmp_path):
    root, dirs = nuget_repo(tmp_path, {"Synth.Agpl": ("1.0.0", nuspec("Synth.Agpl", "1.0.0", "AGPL-3.0-only"))})
    rep = run(root, dirs, sup=sup_file(root, finding="nuget:Synth.Agpl", severity="medium"))
    assert (rep.status, rep.reason, rep.new) == ("FAIL", "licence_denied", 1) and "not applied" in rep.detail
    rep = run(root, dirs, sup=sup_file(root, finding="nuget:Synth.Agpl", severity="high", expires="2027-01-10"))
    assert rep.status == "PASS"


def test_suppressions_of_other_checks_are_ignored(tmp_path):
    root, dirs = _gpl(tmp_path)
    rep = run(root, dirs, sup=sup_file(root, check="PR-01-JS", finding="GHSA-2c7q-9m4v-hx3p"))
    assert (rep.status, rep.new) == ("FAIL", 1)


def test_npm_scoped_suppression(tmp_path):
    root = npm_repo(tmp_path / "r", {"@synth/gpl": {"version": "1.0.0", "license": "GPL-3.0-only"}})
    rep = run(root, sup=sup_file(root, finding="npm:@synth/gpl@1.0.0"))
    assert rep.status == "PASS"


# --------------------------------------------------------------------------- result file and command


def test_findings_sidecar_names_package_and_version(tmp_path):
    root, dirs = _gpl(tmp_path)
    rep = run(root, dirs)
    L.write(rep, tmp_path / "results", tmp_path / "findings")
    side = json.loads((tmp_path / "findings" / "PR-11.json").read_text())
    assert side[0]["package"] == "nuget:Synth.Gpl" and side[0]["version"] == "1.0.0"
    assert side[0]["file"] == "src/App/packages.lock.json"
    back = result.read(tmp_path / "results" / "PR-11.result")
    assert (back.status, back.reason, back.new_findings) == ("FAIL", "licence_copyleft", 1)


def _cli(args, env_extra, cwd):
    env = {k: v for k, v in os.environ.items() if not k.startswith(("HARNESS_", "GITHUB_"))}
    env.update({"PYTHONPATH": str(HARNESS / "lib"), "HARNESS_HOME": str(HARNESS)}, **env_extra)
    return subprocess.run([sys.executable, "-m", "harnesslib", *args], env=env, capture_output=True, text=True, cwd=str(cwd))


def test_command_writes_result_and_sbom(tmp_path):
    root, dirs = _gpl(tmp_path)
    (root / "App.sln").write_text("")
    out = tmp_path / "out"
    p = _cli(["licences", "--packages-dir", dirs[0], "--sbom-out", str(out / "app.cdx.json")],
             {"HARNESS_REPO_ROOT": str(root), "HARNESS_RESULTS_DIR": str(out / "results"),
              "HARNESS_FINDINGS_DIR": str(out / "findings"), "NUGET_PACKAGES": str(tmp_path / "none")}, root)
    assert p.returncode == 0, p.stderr
    assert "PR-11: FAIL licence_copyleft" in p.stdout
    assert result.read(out / "results" / "PR-11.result").status == "FAIL"
    assert json.loads((out / "app.cdx.json").read_text())["components"][0]["name"] == "Synth.Gpl"


def test_command_default_sbom_path_and_check_choice(tmp_path):
    root = tmp_path / "r"
    root.mkdir()
    (root / "App.sln").write_text("")
    out = tmp_path / "o"
    p = _cli(["licences"], {"HARNESS_REPO_ROOT": str(root), "HARNESS_RESULTS_DIR": str(out / "results")}, root)
    assert p.returncode == 0, p.stderr
    assert result.read(out / "results" / "PR-11.result").not_configured
    assert (out / "sbom" / "sbom.cdx.json").is_file()
    p = _cli(["licences", "--check", "PR-01"], {"HARNESS_REPO_ROOT": str(root)}, root)
    assert p.returncode != 0


def test_package_folder_inside_the_repo_from_an_assets_file_is_never_read(tmp_path, monkeypatch):
    """A committed obj/project.assets.json could point packageFolders at a planted nuspec in the repo."""
    root, dirs = nuget_repo(tmp_path, {"Synth.Gpl": ("1.0.0", nuspec("Synth.Gpl", "1.0.0", "GPL-3.0-only"))})
    planted = root / "planted" / "synth.gpl" / "1.0.0"
    planted.mkdir(parents=True)
    (planted / "synth.gpl.nuspec").write_text(nuspec("Synth.Gpl", "1.0.0", "MIT"))
    obj = root / "src" / "Other" / "obj"
    obj.mkdir(parents=True)
    (obj / "project.assets.json").write_text(json.dumps({"version": 3, "libraries": {},
                                                         "packageFolders": {str(root / "planted"): {}}}))
    monkeypatch.setenv("NUGET_PACKAGES", dirs[0])
    rep = run(root)
    assert (rep.status, rep.reason) == ("FAIL", "licence_copyleft")
    assert all(not str(d).startswith(str(root)) for d in sbom.packages_dirs([], [str(root / "planted")], repo_root=root))
