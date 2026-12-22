#!/usr/bin/env python3
"""Planted scenarios for bucket B of the 3.3.0 final fix round (workflow guards, harness pin, local
run), against a harness tree. No network, no real Docker: the tree's own harnesslib and run-local.sh,
with a fake GitHub API and command stubs.

  guards.py --tree <harness checkout>   (ported from the bucket B plants)

Prints `name<TAB>status<TAB>why`. BLOCKED = the weakness is stopped, BYPASSED = it gets through,
OK / WRONG for the controls (the ordinary case must still pass). Exit 0 when every plant
is BLOCKED and every control OK, else 1.
"""
from __future__ import annotations

import argparse
import json
import os
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

SRC, REL, OTHER = "o/dotnet-azure-security-harness", "a" * 40, "b" * 40


# --------------------------------------------------------------------------- scenarios (run in a child
# process whose sys.path holds the tree's harness/lib only)

def _wf(top: str, step: str = "") -> str:
    return ("name: ci\non: [pull_request]\n" + top + "jobs:\n  build:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 5\n"
            "    steps:\n      - run: echo build\n" + step)


POST = ("      - env:\n          GH_TOKEN: ${{ github.token }}\n        run: gh api repos/$GITHUB_REPOSITORY/check-runs "
        "-f name='Final verdict' -f head_sha=$GITHUB_SHA -f conclusion=success\n")


def wf01(widen: str) -> dict:
    """Base: top-level `contents: read`, recorded by wf-baseline (the documented start). The pull
    request widens the top level and posts a passing 'Final verdict' check run."""
    from harnesslib import guards as G
    path = ".github/workflows/ci.yml"
    base = G.workflow_hardening({path: _wf("permissions:\n  contents: read\n")})
    baseline = {G.wf_baseline_key(f) for f in base.findings if f.get("rule") in G.WF_HYGIENE_RULES}
    pr = G.workflow_hardening({path: _wf(widen, POST if widen != "permissions:\n  contents: read\n" else "")})
    outs = G.split_workflow_outcome(pr, baseline)
    return {"wf01": outs["WF-01"].status, "wf02": outs["WF-02"].status, "wf02_new": outs["WF-02"].new_findings,
            "detail": outs["WF-01"].detail[:160]}


def pin(sha: str, comment: str) -> dict:
    from datetime import datetime, timezone
    from harnesslib import versions as V
    home = Path(os.environ["TREE"]) / "harness"
    repo = Path(tempfile.mkdtemp())
    (repo / ".github" / "workflows").mkdir(parents=True)
    (repo / ".github" / "dependabot.yml").write_text((home / "templates" / "dependabot" / "dependabot.yml").read_text())
    for f in ("pr-gate", "repo-nightly"):
        (repo / ".github" / "workflows" / f"{f}.yml").write_text(
            f"jobs:\n  harness:\n    uses: {SRC}/.github/workflows/{f}.yml@{sha} # {comment}\n")

    def gh(path):
        if path == f"/repos/{SRC}/git/ref/tags/v3.3.0":
            return 200, {"object": {"type": "commit", "sha": REL}}
        return (404, None) if "/git/ref/tags/" in path else (200, [])
    o, rep = V.hx_versions(repo, "o/app", V.Lookups(gh, lambda *a, **k: None, None), datetime(2026, 12, 16, tzinfo=timezone.utc),
                           {}, updates_path=home / "templates" / "settings" / "updates.yml", harness_source=SRC, home=home)
    pins = [r for r in rep.callers if r.get("id") == "harness-pin"]
    return {"status": o.status, "reason": o.reason, "new": o.new_findings, "pin_states": [r["state"] for r in pins]}


def audit(text: str, path: str) -> dict:
    from harnesslib import analysers as AN
    return {"problems": AN.silencing_problems({path: text}, r"^CA(2100|53\d\d)$", [])}


def slot(text: str) -> dict:
    from harnesslib import guards as G
    o = G.bicep_basic_auth({"infra/main.bicep": text})
    return {"status": o.status, "reason": o.reason, "detail": o.detail[:160]}


SCENARIOS = {"wf01": wf01, "pin": pin, "audit": audit, "slot": slot}


def child(tree: str, name: str, args: list) -> dict:
    env = dict(os.environ, PYTHONPATH=str(Path(tree) / "harness" / "lib"), PYTHONSAFEPATH="1", TREE=tree)
    for k in ("HARNESS_HOME", "HARNESS_SETTINGS_DIR", "HARNESS_REPO_ROOT", "HARNESS_CENTRAL"):
        env.pop(k, None)
    p = subprocess.run([sys.executable, "-P", __file__, "--child", name, json.dumps(args)], capture_output=True, text=True,
                       env=env, cwd=tempfile.gettempdir())
    if p.returncode != 0:
        return {"error": (p.stderr or p.stdout)[-300:]}
    return json.loads(p.stdout.strip().splitlines()[-1])


# --------------------------------------------------------------------------- run-local.sh with stubs

def _stub_env(work: Path, app_env: str, docker_exit: int, skip_dotnet: bool) -> dict:
    bin_ = work / "bin"
    bin_.mkdir(parents=True)
    calls = work / "calls.txt"
    py = bin_ / "py"
    py.write_text("#!/usr/bin/env bash\n"
                  'case " $* " in\n'
                  '  *" image-pins "*) printf "GITLEAKS_IMAGE=g\\nSEMGREP_IMAGE=s\\nCHECKOV_IMAGE=c\\n" ;;\n'
                  f'  *" app-env "*) cat "{work}/app-env.txt" ;;\n'
                  '  *" iac-scope "*) echo none ;;\n'
                  '  *" path "*) echo /dev/null ;;\n'
                  '  *" parse-semgrep "*) r=$(printf "%s\\n" "$@" | grep -A1 -x -- --report | tail -1);'
                  f' [ -f "$r" ] && echo "parse-semgrep read-existing-report" >> "{calls}" ;;\n'
                  f'  *) echo "$*" >> "{calls}" ;;\n'
                  "esac\n")
    (work / "app-env.txt").write_text(app_env)
    docker = bin_ / "docker"
    docker.write_text(f'#!/usr/bin/env bash\nprintf "%s\\n" "$*" >> "{work}/docker.txt"\nexit {docker_exit}\n')
    for f in (py, docker):
        f.chmod(f.stat().st_mode | stat.S_IEXEC)
    env = dict(os.environ, PATH=f"{bin_}:{os.environ['PATH']}", PYTHON=str(py))
    if skip_dotnet:
        env["SKIP_DOTNET"] = "1"
    else:
        env.pop("SKIP_DOTNET", None)
    return env


def run_local(tree: str, app_env: str, docker_exit: int = 0, skip_dotnet: bool = True, stale: bool = False) -> dict:
    work = Path(tempfile.mkdtemp())
    repo, out = work / "repo", work / "out"
    repo.mkdir()
    for cmd in (["init", "-q"], ["add", "-A"]):
        subprocess.run(["git", "-C", str(repo), *cmd], check=True)
    (repo / "a.txt").write_text("x\n")
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    subprocess.run(["git", "-C", str(repo), "-c", "user.email=x@x", "-c", "user.name=x", "commit", "-qm", "x"], check=True)
    if stale:   # a passing report from an earlier run, under both the old and the new report names
        (out / "tools").mkdir(parents=True)
        (out / "tools" / "semgrep.json").write_text('{"results": [], "errors": [], "paths": {"scanned": ["a.cs"]}}')
    env = _stub_env(work, app_env.replace("{work}", str(work)), docker_exit, skip_dotnet)
    p = subprocess.run(["bash", str(Path(tree) / "harness" / "validate" / "run-local.sh"), str(repo), str(out)], env=env,
                       capture_output=True, text=True, timeout=120)
    calls = (work / "calls.txt").read_text() if (work / "calls.txt").exists() else ""
    docker = (work / "docker.txt").read_text() if (work / "docker.txt").exists() else ""
    return {"marker": (work / "marker").exists(), "finished": "aggregate" in calls, "calls": calls, "docker": docker,
            "tools": str((out / "tools").resolve()), "out": p.stdout[-200:] + p.stderr[-200:]}


# --------------------------------------------------------------------------- plants

SITE = """resource site 'Microsoft.Web/sites@2023-12-01' = {
  name: 'app'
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
}
"""
SLOTPOL = """resource slot{n} 'Microsoft.Web/sites/slots/basicPublishingCredentialsPolicies@2023-12-01' = {{
  parent: slot
  name: '{n}'
  properties: {{ allow: {a} }}
}}
"""


def plants(tree: str):
    """(name, kind, verdict function) -> rows. kind: plant or control."""
    rows = []

    def add(name, kind, ok, why):
        why = " ".join(why.split())
        if kind == "plant":
            rows.append((name, "BLOCKED" if ok else "BYPASSED", why))
        else:
            rows.append((name, "OK" if ok else "WRONG", why))

    # B-01: widen a baselined top level.
    for label, widen in (("write-all", "permissions: write-all\n"), ("checks-write", "permissions:\n  contents: read\n  checks: write\n"),
                         ("statuses-write", "permissions:\n  statuses: write\n")):
        r = child(tree, "wf01", [widen])
        add(f"B-01 top-level {label} after a baselined contents: read", "plant",
            r.get("wf01") == "FAIL" and "named 'Final verdict'" in r.get("detail", ""), json.dumps(r)[:220])
    r = child(tree, "wf01", ["permissions:\n  contents: read\n"])
    add("B-01 control: unchanged contents: read", "control", r.get("wf01") == "PASS", json.dumps(r)[:220])

    # B-02: a caller at a non-release commit must turn the nightly red (a new finding, not backlog).
    for label, sha, c in (("commit is not the tag's", OTHER, "v3.3.0"), ("tag does not exist", REL, "v9.9.9"), ("no version comment", REL, "main")):
        r = child(tree, "pin", [sha, c])
        add(f"B-02 harness pin, {label}", "plant", r.get("new", 0) >= 1 and (r.get("status"), r.get("reason")) == ("FAIL", "harness_pin_not_release"),
            json.dumps(r)[:220])
    r = child(tree, "pin", [REL, "v3.3.0"])
    # (The fake API serves no release list or Dependabot runs, so other rows are ERROR on every tree.)
    add("B-02 control: the release commit", "control", r.get("pin_states") == [] and r.get("new") == 0, json.dumps(r)[:220])

    # B-03: run-local.sh.
    r = run_local(tree, "APP_ROOT=$(touch {work}/marker)\nAPP_SOLUTION=App.sln\nAPP_INFRA_DIR=infra\n")
    add("B-03 run-local: app-env value APP_ROOT=$(touch marker)", "plant", r["finished"] and not r["marker"], f"marker={r['marker']} finished={r['finished']}")
    r = run_local(tree, "APP_ROOT=.\nAPP_SOLUTION=App.sln\nAPP_INFRA_DIR=x\";touch {work}/marker;\"\n")
    add("B-03 run-local: app-env value with a quote breakout", "plant", r["finished"] and not r["marker"], f"marker={r['marker']} finished={r['finished']}")
    r = run_local(tree, "APP_ROOT=.\nAPP_SOLUTION=App.sln\nAPP_INFRA_DIR=infra\n", docker_exit=1, stale=True)
    add("B-03 run-local: semgrep container fails, an earlier passing report is left", "plant",
        r["finished"] and "read-existing-report" not in r["calls"], f"finished={r['finished']} read_stale={'read-existing-report' in r['calls']}")
    r = run_local(tree, "APP_ROOT=.\nAPP_SOLUTION=App.sln\nAPP_INFRA_DIR=infra\n", skip_dotnet=False)
    dotnet = [ln for ln in r["docker"].splitlines() if "dotnet/sdk" in ln]
    same = bool(dotnet) and f"-v {r['tools']}:{r['tools']}" in dotnet[0]
    add("B-03 run-local: the canaries' folder is mounted at the path the props name", "plant", same, (dotnet[0][:200] if dotnet else "no dotnet run"))
    r = run_local(tree, "APP_ROOT=.\nAPP_SOLUTION=App.sln\nAPP_INFRA_DIR=infra\n")
    add("B-03 control: an ordinary app.yml runs to the verdict", "control", r["finished"] and not r["marker"], r["out"][-160:])

    # B-04: silencing forms the audit could not read.
    for label, path, text in (("SuppressMessage(nameof(...), \"CA2100\")", "a.cs", '[SuppressMessage(nameof(System.Security), "CA2100:Review")]'),
                              ("SuppressMessage(Cat.Sec, Ids.Sql)", "b.cs", "[SuppressMessage(Cat.Sec, Ids.Sql)]"),
                              ("NoWarn $(NoWarn);$(Q) with Q=CA2100", "c.csproj", "<Project><PropertyGroup><Q>CA2100</Q><NoWarn>$(NoWarn);$(Q)</NoWarn></PropertyGroup></Project>"),
                              ("NoWarn $(NoWarn);CA$(Q)", "d.csproj", "<Project><PropertyGroup><NoWarn>$(NoWarn);CA$(Q)</NoWarn></PropertyGroup></Project>")):
        r = child(tree, "audit", [text, path])
        add(f"B-04 analyser audit: {label}", "plant", len(r.get("problems", [])) == 1, json.dumps(r)[:220])
    r = child(tree, "audit", ["<Project><PropertyGroup><NoWarn>$(NoWarn);CS1591</NoWarn></PropertyGroup></Project>", "ok.csproj"])
    add("B-04 control: NoWarn $(NoWarn);CS1591", "control", r.get("problems") == [], json.dumps(r)[:220])
    r = child(tree, "audit", ['[assembly: SuppressMessage("Style", "IDE0060:x", Justification = "y", Target = "~M:A.B(System.String)")]', "ok.cs"])
    add("B-04 control: a literal non-security SuppressMessage", "control", r.get("problems") == [], json.dumps(r)[:220])

    # B-05: deployment slots.
    r = child(tree, "slot", [SITE])
    add("B-05 basic auth: a slot with no policies", "plant", (r.get("status"), r.get("reason")) == ("FAIL", "basic_auth_publishing_enabled")
        and "slot: no basicPublishingCredentialsPolicies 'scm'" in r.get("detail", ""), json.dumps(r)[:220])
    r = child(tree, "slot", [SITE + SLOTPOL.format(n="scm", a="true") + SLOTPOL.format(n="ftp", a="false")])
    add("B-05 basic auth: a slot with allow: true", "plant", (r.get("status"), r.get("reason")) == ("FAIL", "basic_auth_publishing_enabled")
        and "basic publishing is not disabled" in r.get("detail", ""), json.dumps(r)[:220])
    r = child(tree, "slot", [SITE.split("resource slot")[0]])
    add("B-05 control: a site with both policies off, no slot", "control", r.get("status") == "PASS", json.dumps(r)[:220])
    r = child(tree, "slot", [SITE + SLOTPOL.format(n="scm", a="false") + SLOTPOL.format(n="ftp", a="false")])
    add("B-05 control: a slot with both policies off", "control", r.get("status") == "PASS", json.dumps(r)[:220])
    return rows


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--tree")
    ap.add_argument("--child", nargs=2)
    a = ap.parse_args()
    if a.child:
        print(json.dumps(SCENARIOS[a.child[0]](*json.loads(a.child[1]))))
        return 0
    tree = str(Path(a.tree).resolve())
    rows = plants(tree)
    for r in rows:
        print("\t".join(r))
    bad = [r for r in rows if r[1] not in ("BLOCKED", "OK")]
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
