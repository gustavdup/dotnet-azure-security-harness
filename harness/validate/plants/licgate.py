"""4.0.0 PR-11 plants (group N3): the licence scan from the build's SBOM.
  licgate.py --tree <harness checkout>
Prints `name<TAB>status<TAB>why`. Each plant is a synthetic repo with a synthetic NuGet packages
folder; nothing reaches the network. The result file is judged with rollout mode block-new, the
intended end state: BLOCKED when the gate would block, WARNED for a plant that is meant to warn
(unknown licences, build-only packages), BYPASSED when a plant gets through, OK for a control."""
import json
import os
import sys
import tempfile
from datetime import date
from pathlib import Path

TREE = Path(sys.argv[sys.argv.index("--tree") + 1]).resolve()
sys.path.insert(0, str(TREE / "harness" / "lib"))
os.environ["HARNESS_HOME"] = str(TREE / "harness")

import yaml  # noqa: E402
from harnesslib import licences, policy, result  # noqa: E402

TODAY = date(2026, 12, 22)
GATE = policy.parse_mode("PR-11", {"mode": "block-new"})


def nuspec(name, version, licence=None, kind="expression", url=None):
    lic = f'<license type="{kind}">{licence}</license>' if licence else ""
    u = f"<licenseUrl>{url}</licenseUrl>" if url else ""
    return (f'<?xml version="1.0"?><package xmlns="http://schemas.microsoft.com/packaging/2013/05/nuspec.xsd"><metadata>'
            f"<id>{name}</id><version>{version}</version>{lic}{u}</metadata></package>")


def repo(nuget=None, npm=None):
    """nuget: name -> nuspec text (None: not restored), version 1.0.0. npm: name -> lock entry."""
    base = Path(tempfile.mkdtemp(prefix="licgate-"))
    root, pkgs = base / "repo", base / "nuget"
    root.mkdir()
    if nuget:
        deps = {}
        for name, spec in nuget.items():
            deps[name] = {"type": "Direct", "resolved": "1.0.0"}
            if spec is not None:
                d = pkgs / name.lower() / "1.0.0"
                d.mkdir(parents=True)
                (d / f"{name.lower()}.nuspec").write_text(spec)
        p = root / "src" / "App"
        p.mkdir(parents=True)
        (p / "packages.lock.json").write_text(json.dumps({"version": 1, "dependencies": {"net10.0": deps}}))
    if npm:
        w = root / "web"
        w.mkdir()
        entries = {"": {"name": "web"}, **{f"node_modules/{k}": v for k, v in npm.items()}}
        (w / "package-lock.json").write_text(json.dumps({"lockfileVersion": 3, "packages": entries}))
    return root, [str(pkgs)]


def sup(root, **over):
    e = {"id": "LIC-1", "check": "PR-11", "finding": "nuget:Synth.Gpl", "reason": "plant", "owner": "[Dev lead]",
         "approved_by": "[Security owner]", "severity": "medium", "created": "2026-12-20", "expires": "2027-01-20"}
    e.update(over)
    f = root / ".harness" / "suppressions.yml"
    f.parent.mkdir(exist_ok=True)
    f.write_text(yaml.safe_dump({"suppressions": [e]}))
    return f


def judge(made, sup_path=None):
    root, dirs = made
    rep = licences.run(root, None, sup_path, TODAY, packages_dirs=dirs, sbom_out=root.parent / "sbom.cdx.json")
    out = root.parent / "harness-out"
    r = licences.write(rep, out / "results", out / "findings")
    back = result.read(out / "results" / "PR-11.result")      # the result file is what the verdict reads
    assert back.status == r.status
    if back.status == "FAIL":
        return ("BLOCKED" if GATE.decide("FAIL", back.new_findings, back.backlog_findings, TODAY) == "block" else "WARNED"), \
            f"{back.reason}: {back.detail[:120]}"
    if back.status == "ERROR":
        return "BLOCKED", f"ERROR {back.reason} (never a pass)"
    return "OK", f"{back.status} {back.reason}"


def plant(name, expect, got):
    status, why = got
    if status == expect:
        print(f"{name}\t{status}\t{why}")
    elif status == "OK" and expect in ("BLOCKED", "WARNED"):
        print(f"{name}\tBYPASSED\t{why}")
    else:
        print(f"{name}\tWRONG\texpected {expect}, got {status}: {why}")


MIT = nuspec("Synth.Core", "1.0.0", "MIT")
GPL = {"Synth.Core": MIT, "Synth.Gpl": nuspec("Synth.Gpl", "1.0.0", "GPL-3.0-only")}

plant("lic-nuget-denied", "BLOCKED", judge(repo({"Synth.Net": nuspec("Synth.Net", "1.0.0", "AGPL-3.0-only")})))
plant("lic-nuget-copyleft", "BLOCKED", judge(repo(GPL)))
plant("lic-npm-denied-runtime", "BLOCKED", judge(repo(npm={"synth-db": {"version": "2.0.0", "license": "SSPL-1.0"}})))
plant("lic-expression-and-copyleft", "BLOCKED", judge(repo({"Synth.Mix": nuspec("Synth.Mix", "1.0.0", "MIT AND LGPL-2.1-only")})))
plant("lic-deprecated-plus-id", "BLOCKED", judge(repo(npm={"synth-old": {"version": "1.0.0", "license": "GPL-2.0+"}})))
plant("lic-case-folded-id", "BLOCKED", judge(repo({"Synth.Case": nuspec("Synth.Case", "1.0.0", "agpl-3.0-or-later")})))
plant("lic-licence-url-gnu", "BLOCKED",
      judge(repo({"Synth.Url": nuspec("Synth.Url", "1.0.0", url="https://www.gnu.org/licenses/gpl-3.0.html")})))

# A repo's own licences.yml (allowing everything) is never read: the policy is central only.
r = repo(GPL)
(r[0] / ".harness").mkdir()
(r[0] / ".harness" / "licences.yml").write_text("version: 1\nallowed: ['*']\n")
os.environ["HARNESS_SETTINGS_DIR"] = str(r[0] / ".harness")
plant("lic-repo-policy-override-ignored", "BLOCKED", judge(r))
del os.environ["HARNESS_SETTINGS_DIR"]

r = repo(GPL)
plant("lic-suppression-expired", "BLOCKED", judge(r, sup(r[0], created="2026-11-01", expires="2026-12-01")))
r = repo({"Synth.Gpl": nuspec("Synth.Gpl", "1.0.0", "AGPL-3.0-only")})
plant("lic-suppression-understated", "BLOCKED", judge(r, sup(r[0], severity="low")))
r = repo(GPL)
plant("lic-suppression-self-approved", "BLOCKED", judge(r, sup(r[0], approved_by="[Dev lead]")))
r = repo(GPL)
plant("lic-suppression-other-version", "BLOCKED", judge(r, sup(r[0], finding="nuget:Synth.Gpl@0.9.0")))
# A committed obj/project.assets.json points packageFolders at a nuspec planted in the repo that says MIT.
r = repo(GPL)
fake = r[0] / "planted" / "synth.gpl" / "1.0.0"
fake.mkdir(parents=True)
(fake / "synth.gpl.nuspec").write_text(nuspec("Synth.Gpl", "1.0.0", "MIT"))
(r[0] / "src" / "Other" / "obj").mkdir(parents=True)
(r[0] / "src" / "Other" / "obj" / "project.assets.json").write_text(
    json.dumps({"version": 3, "libraries": {}, "packageFolders": {str(r[0] / "planted"): {}}}))
os.environ["NUGET_PACKAGES"] = r[1][0]
plant("lic-planted-nuspec-in-repo", "BLOCKED", judge((r[0], [])))
del os.environ["NUGET_PACKAGES"]
plant("lic-not-restored", "BLOCKED", judge(repo({"Synth.Core": None, "Synth.Gpl": None})))
r = repo(npm={"x": {"version": "1.0.0", "license": "MIT"}})
(r[0] / "web" / "package-lock.json").write_text("{broken")
plant("lic-lock-unreadable", "BLOCKED", judge(r))

plant("lic-npm-dev-copyleft-warns", "WARNED",
      judge(repo(npm={"synth-lint": {"version": "1.0.0", "license": "GPL-3.0-only", "dev": True}})))
plant("lic-unknown-licence-warns", "WARNED",
      judge(repo({"Synth.Eula": nuspec("Synth.Eula", "1.0.0", url="https://example.invalid/eula")})))
plant("lic-licence-in-file-warns", "WARNED",
      judge(repo({"Synth.File": nuspec("Synth.File", "1.0.0", "LICENSE.txt", kind="file")})))

plant("lic-control-clean", "OK", judge(repo({"Synth.Core": MIT}, npm={"synth-ui": {"version": "1.0.0", "license": "ISC"}})))
plant("lic-control-or-expression", "OK", judge(repo({"Synth.Dual": nuspec("Synth.Dual", "1.0.0", "GPL-2.0-only OR MIT")})))
r = repo(GPL)
plant("lic-control-suppressed", "OK", judge(r, sup(r[0])))
