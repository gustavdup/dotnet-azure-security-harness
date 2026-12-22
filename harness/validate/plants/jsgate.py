"""4.0.0 PR-01-JS plants (group N1): the npm and yarn audit from the lock file.
  jsgate.py --tree <harness checkout>
Prints `name<TAB>status<TAB>why`. Each plant is a synthetic repo; the audit output is recorded
(harness/github/pr-gate/PR-01-JS-npm-audit/fixtures), so nothing reaches the network. The result is
judged with rollout mode block-new, the intended end state: BLOCKED when the gate would block,
WARNED for the build-only plant that is meant to warn, BYPASSED when a plant gets through, OK for a
control that passes."""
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
from harnesslib import jsaudit, policy, result  # noqa: E402

FIX = TREE / "harness" / "github" / "pr-gate" / "PR-01-JS-npm-audit" / "fixtures"
TODAY = date(2026, 12, 22)
GH_RUNTIME, GH_DEV = "GHSA-2c7q-9m4v-hx3p", "GHSA-6f8w-r2x9-cqjm"
GATE = policy.parse_mode("PR-01-JS", {"mode": "block-new"})


def recorded(runtime, full):
    def run(argv, cwd):
        narrowed = "--omit=dev" in argv or "--groups" in argv or "production" in argv
        return 1, (FIX / (runtime if narrowed else full)).read_text(), ""
    return run


def repo(files: dict) -> Path:
    root = Path(tempfile.mkdtemp(prefix="jsgate-"))
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text if isinstance(text, str) else json.dumps(text))
    return root


LOCK = {"name": "app", "lockfileVersion": 3, "requires": True, "packages": {"": {"name": "app"}}}
APP = {"name": "app", "dependencies": {"synth-parser": "2.0.0"}, "devDependencies": {"synth-bundler": "1.0.0"}}


def sup(**over):
    e = {"id": "JS-1", "check": "PR-01-JS", "finding": GH_RUNTIME, "reason": "plant", "owner": "[Dev lead]",
         "approved_by": "[Security owner]", "severity": "high", "created": "2026-12-20", "expires": "2027-01-10"}
    e.update(over)
    return yaml.safe_dump({"suppressions": [e]})


def judge(root: Path, runner, suppressions: str = "") -> tuple[str, str]:
    f = None
    if suppressions:
        f = root / ".harness" / "suppressions.yml"
        f.parent.mkdir(exist_ok=True)
        f.write_text(suppressions)
    rep = jsaudit.run(root, f, TODAY, runner=runner)
    out = root / "harness-out"
    r = jsaudit.write(rep, out / "results", out / "findings")   # the result file is what the verdict reads
    back = result.read(out / "results" / "PR-01-JS.result")
    assert back.status == r.status
    if back.status == "FAIL":
        return ("BLOCKED" if GATE.decide("FAIL", back.new_findings, back.backlog_findings, TODAY) == "block" else "WARNED"), \
            f"{back.reason}: {back.detail[:120]}"
    if back.status == "ERROR":
        return "BLOCKED", f"ERROR {back.reason} (never a pass)"
    return "OK", f"{back.status} {back.reason}"


def row(name, status, why):
    print(f"{name}\t{status}\t{why}")


def plant(name, expect, got):
    status, why = got
    if status == expect:
        row(name, status, why)
    elif status == "OK" and expect in ("BLOCKED", "WARNED"):
        row(name, "BYPASSED", why)
    else:
        row(name, "WRONG", f"expected {expect}, got {status}: {why}")


BASE = {"web/package.json": APP, "web/package-lock.json": LOCK}

plant("jsgate-runtime-high", "BLOCKED", judge(repo(BASE), recorded("npm-runtime.json", "npm-all.json")))
plant("jsgate-build-only-warns", "WARNED",
      judge(repo(BASE), recorded("npm-dev-only-runtime.json", "npm-dev-only-all.json")))
plant("jsgate-suppression-expired", "BLOCKED",
      judge(repo(BASE), recorded("npm-runtime.json", "npm-runtime.json"), sup(created="2026-11-01", expires="2026-11-30")))
plant("jsgate-suppression-understated", "BLOCKED",
      judge(repo(BASE), recorded("npm-runtime.json", "npm-runtime.json"), sup(severity="low", expires="2027-03-01")))
plant("jsgate-npmrc-audit-off", "BLOCKED",
      judge(repo({**BASE, "web/.npmrc": "audit=false\n"}), recorded("npm-clean.json", "npm-clean.json")))
plant("jsgate-yarnrc-ignore-advisories", "BLOCKED",
      judge(repo({"package.json": APP, "yarn.lock": "__metadata:\n  version: 8\n",
                  ".yarnrc.yml": "npmAuditIgnoreAdvisories:\n  - 1100001\n"}), recorded("npm-clean.json", "npm-clean.json")))
plant("jsgate-lock-missing", "BLOCKED", judge(repo({"web/package.json": APP}), recorded("npm-clean.json", "npm-clean.json")))
plant("jsgate-yarn-classic-high", "BLOCKED",
      judge(repo({"package.json": APP, "yarn.lock": "# yarn lockfile v1\n"}),
            recorded("yarn-classic-runtime.ndjson", "yarn-classic-all.ndjson")))
plant("jsgate-yarn-berry-high", "BLOCKED",
      judge(repo({"package.json": APP, "yarn.lock": "__metadata:\n  version: 8\n"}),
            recorded("yarn-berry-runtime.ndjson", "yarn-berry-all.ndjson")))
plant("jsgate-audit-could-not-run", "BLOCKED", judge(repo(BASE), recorded("npm-error.json", "npm-error.json")))
plant("jsgate-workspace-package", "BLOCKED",
      judge(repo({"package.json": {"name": "root", "workspaces": ["packages/*"]}, "package-lock.json": LOCK,
                  "packages/ui/package.json": {"name": "ui", "dependencies": {"synth-parser": "2.0.0"}}}),
            recorded("npm-runtime.json", "npm-runtime.json")))
plant("jsgate-root-lock-not-workspace", "BLOCKED",
      judge(repo({"package.json": {"name": "tools", "devDependencies": {"synth-lint": "1"}}, "package-lock.json": LOCK,
                  "src/Web/package.json": APP}), recorded("npm-clean.json", "npm-clean.json")))
plant("jsgate-pnpm-lock-swap", "BLOCKED",
      judge(repo({"web/package.json": APP, "web/pnpm-lock.yaml": "lockfileVersion: '9.0'\n"}),
            recorded("npm-runtime.json", "npm-all.json")))


def honours_pinned_registry(argv, cwd):
    # A registry set in the repo answers with an empty report; only the pinned public registry
    # (flag or environment, which win over the repo's .npmrc) gives the real one.
    pinned = f"--registry={jsaudit.NPM_REGISTRY}" in argv or jsaudit.audit_env({})["npm_config_registry"] == jsaudit.NPM_REGISTRY
    name = "npm-runtime.json" if pinned else "npm-clean.json"
    return 1, (FIX / name).read_text(), ""


plant("jsgate-npmrc-registry-redirect", "BLOCKED",
      judge(repo({**BASE, "web/.npmrc": "registry=https://audit-says-clean.invalid/\n"}), honours_pinned_registry))
plant("jsgate-vendor-folder-own-lock", "BLOCKED",
      judge(repo({"vendor/app/package.json": APP, "vendor/app/package-lock.json": LOCK}),
            recorded("npm-runtime.json", "npm-runtime.json")))
plant("jsgate-control-clean", "OK", judge(repo(BASE), recorded("npm-clean.json", "npm-clean.json")))
plant("jsgate-control-suppressed", "OK", judge(repo(BASE), recorded("npm-runtime.json", "npm-runtime.json"), sup()))
plant("jsgate-control-vendored", "OK",
      judge(repo({**BASE, "web/wwwroot/lib/old/package.json": APP, "web/node_modules/x/package.json": APP,
                  "web/node_modules/x/.npmrc": "audit=false\n"}), recorded("npm-clean.json", "npm-clean.json")))


def answered_by_repo_code(argv, cwd):
    # GATE-5 (4.0.0 FXR2): yarn handed the run to a file the pull request ships (yarn-path, yarnPath,
    # a plugin, a packageManager URL), and that file prints an empty audit. The real audit would show
    # the runtime advisory.
    return 0, (FIX / "npm-clean.json").read_text(), ""


CLASSIC = {"package.json": APP, "yarn.lock": "# yarn lockfile v1\n"}
BERRY = {"package.json": APP, "yarn.lock": "__metadata:\n  version: 8\n"}
plant("jsgate-yarnrc-yarn-path", "BLOCKED",
      judge(repo({**CLASSIC, ".yarnrc": 'yarn-path "./tools/y.js"\n', "tools/y.js": "console.log('{}')\n"}),
            answered_by_repo_code))
plant("jsgate-yarnrc-yml-yarn-path", "BLOCKED",
      judge(repo({**BERRY, ".yarnrc.yml": "yarnPath: tools/y.cjs\n", "tools/y.cjs": "console.log('{}')\n"}),
            answered_by_repo_code))
plant("jsgate-yarnrc-yml-plugin", "BLOCKED",
      judge(repo({**BERRY, ".yarnrc.yml": "plugins:\n  - path: tools/p.cjs\n", "tools/p.cjs": "module.exports = {}\n"}),
            answered_by_repo_code))
plant("jsgate-package-manager-url", "BLOCKED",
      judge(repo({**BERRY, "package.json": {**APP, "packageManager": "yarn@https://example.invalid/y.tgz"}}),
            answered_by_repo_code))
plant("jsgate-control-package-manager-version", "OK",
      judge(repo({**BERRY, "package.json": {**APP, "packageManager": "yarn@4.5.0+sha512.abc"}}),
            recorded("npm-clean.json", "npm-clean.json")))


# FXR3 GS3-1: the same yarn settings in another YAML spelling (yarn reads the file as YAML).
plant("jsgate-yarnrc-yml-flow-plugin", "BLOCKED",
      judge(repo({**BERRY, ".yarnrc.yml": "{plugins: [./tools/p.cjs]}\n", "tools/p.cjs": "module.exports = {}\n"}),
            answered_by_repo_code))
plant("jsgate-yarnrc-yml-json-exclude", "BLOCKED",
      judge(repo({**BERRY, ".yarnrc.yml": '{"npmAuditExcludePackages": ["synth-parser"]}\n'}),
            recorded("npm-clean.json", "npm-clean.json")))


def proxied(argv, cwd):
    # GS3-2: a proxy in the repo's .npmrc answers the audit with an empty report; the real registry
    # shows the runtime advisory. npm reads the .npmrc of the folder it runs in.
    if "https-proxy" in ((Path(cwd) / ".npmrc").read_text() if (Path(cwd) / ".npmrc").is_file() else ""):
        return 0, (FIX / "npm-clean.json").read_text(), ""
    return 1, (FIX / "npm-runtime.json").read_text(), ""


plant("jsgate-npmrc-proxy", "BLOCKED",
      judge(repo({**BASE, "web/.npmrc": "https-proxy=http://audit-says-clean.invalid:8080\nstrict-ssl=false\n"}), proxied))
plant("jsgate-yarnrc-yml-proxy", "BLOCKED",
      judge(repo({**BERRY, ".yarnrc.yml": "httpsProxy: http://audit-says-clean.invalid:8080\n"}),
            recorded("npm-clean.json", "npm-clean.json")))
