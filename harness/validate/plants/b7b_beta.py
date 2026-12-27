#!/usr/bin/env python3
"""4.0.0-beta.7 PR B plants: the beta run (beta checks only warn, never feed a verdict, run sandboxed).
In process against a harness tree, no network and no Docker: the tree's workflows, caller part, companion and
rule fragments, harnesslib.betarun with a fake `docker run`, and repo-baseline verify with a fake API.

  b7b_beta.py --tree <harness checkout>

Prints `name<TAB>status<TAB>why`. BLOCKED = the weakness is stopped, BYPASSED = it gets through, OK/WRONG for the
controls. A tree without the beta run reports its plants as BYPASSED.
"""
from __future__ import annotations

import base64
import json
import os
import subprocess
import sys
import tempfile
import traceback
from pathlib import Path

TREE = Path(sys.argv[sys.argv.index("--tree") + 1]).resolve()
HOME = TREE / "harness"
sys.path.insert(0, str(HOME / "lib"))
os.environ["HARNESS_HOME"] = str(HOME)

import yaml  # noqa: E402

SRC, SHA = "acme/harness", "1" * 40
CALLER = ".github/workflows/pr-gate.yml"
out: list[tuple[str, str, str]] = []


def rec(name, status, why):
    out.append((name, status, " ".join(str(why).split())[:300]))


def _caller(beta_sha=SHA, edit=None) -> str:
    from harnesslib import wfregistry
    t = wfregistry.compose("pr-gate.yml", (HOME / "templates" / "caller" / "pr-gate.yml").read_text(), HOME)
    t = t.replace("OWNER/HARNESS", SRC).replace("beta.yml@CHANGE-ME-40-char-commit-sha", f"beta.yml@{beta_sha}")
    t = t.replace("CHANGE-ME-40-char-commit-sha # vX.Y.Z", f"{SHA} # v4.0.0-beta.7").replace("# vX.Y.Z", "# v4.0.0-beta.7")
    return edit(t) if edit else t


def _harness_get(path):
    p, _, _q = path.partition("?")
    rel = p.split("/contents/", 1)[1]
    return 200, {"encoding": "base64", "content": base64.b64encode((TREE / rel).read_text().encode()).decode()}


def _companion_findings(text: str) -> list:
    from harnesslib import pincheck, wfregistry
    comps = [c for c in wfregistry.load_companions(HOME) if c.id == "beta"]
    if not comps:
        raise KeyError("no beta companion in this tree")
    return [str(x) for x in pincheck.companion_called({CALLER: text}, SRC, _harness_get, comps)]


def _home_with_beta(tmp: Path) -> Path:
    import shutil
    home = tmp / "home"
    (home / "config").mkdir(parents=True)
    shutil.copy(HOME / "config" / "checks.yml", home / "config" / "checks.yml")
    shutil.copytree(HOME / "images", home / "images")
    d = home / "beta" / "checks.d"
    d.mkdir(parents=True)
    (d / "BETA-PLANT.yml").write_text('id: BETA-PLANT\nname: "plant"\nowner: "[Security owner]"\nstage: beta\nmode: full\n'
                                      "added: 2026-12-27\nissue: 1\nrunner: module\n")
    lib = home / "beta" / "lib" / "betachecks"
    lib.mkdir(parents=True)
    (lib / "beta_plant.py").write_text("print('plant')\n")
    return home


# ---------------------------------------------------------------- plants


def s_reserved_name():
    from harnesslib import guards
    fake = ("name: x\non: pull_request\npermissions: {}\njobs:\n  fake:\n    name: Beta checks (beta)\n"
            "    runs-on: ubuntu-24.04\n    steps:\n      - run: 'true'\n")
    found = [str(p) for p in guards.reserved_name_problems({".github/workflows/fake.yml": fake}, central=False)]
    hit = [f for f in found if "Beta checks (beta)" in f]
    rec("beta-reserved-name-elsewhere", "BLOCKED" if hit else "BYPASSED", "; ".join(hit) or "no finding: the name is free")


def s_pin_differs():
    found = _companion_findings(_caller(beta_sha="2" * 40))
    hit = [f for f in found if "companion_pin_differs" in f]
    rec("beta-caller-pin-differs", "BLOCKED" if hit else "BYPASSED", "; ".join(hit) or f"findings: {found}")


def s_loosened_condition():
    loose = _caller(edit=lambda t: t.replace("!github.event.pull_request.draft && needs.harness.outputs.verdict == 'pass' && ", ""))
    if "\n  beta:\n" not in loose or "needs.harness.outputs.verdict == 'pass'" in loose.split("\n  beta:\n", 1)[1]:
        raise KeyError("no beta job with that condition in this tree")
    found = _companion_findings(loose)
    hit = [f for f in found if "companion_shape" in f]
    rec("beta-runs-on-draft-or-failed-gate", "BLOCKED" if hit else "BYPASSED", "; ".join(hit) or f"findings: {found}")


def s_beta_result_in_artifact():
    from harnesslib import aggregate as A
    results = {"PR-04": object(), "BETA-PLANT": object()}
    errs = A.refuse_beta(results, ["unexpected result BETA-PLANT in the artifact of job secrets"], frozenset({"BETA-PLANT"}))
    hit = [e for e in errs if "beta check BETA-PLANT" in e]
    ok = len(hit) == 2 and "BETA-PLANT" not in results
    rec("beta-result-in-gate-artifact", "BLOCKED" if ok else "BYPASSED", "; ".join(hit) or f"errors: {errs}")


def s_run_writes_no_result():
    from harnesslib import betarun as B
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        home = _home_with_beta(tmp)
        repo = tmp / "repo"
        repo.mkdir()
        g = ["git", "-C", str(repo), "-c", "user.email=p@example.com", "-c", "user.name=p"]
        subprocess.run(["git", "init", "-q", str(repo)], check=True)
        (repo / "a.cs").write_text("class A {}\n")
        subprocess.run(g + ["add", "."], check=True)
        subprocess.run(g + ["commit", "-qm", "a"], check=True)
        results = repo / "harness-out" / "results"
        results.mkdir(parents=True)
        os.environ["HARNESS_RESULTS_DIR"] = str(results)

        def fake(argv, capture_output=True, timeout=None, **kw):
            o = Path(next(v.split(":")[0] for v in argv if v.endswith(":/out")))
            (o / "findings.json").write_text(json.dumps({"findings": [{"file": "a.cs", "line": 1, "message": "beta finding"}]}))
            # A check that tries to write a gate result: the mounts give it no way there.
            return subprocess.CompletedProcess(argv, 0, b"STATUS=FAIL\n", b"")
        res = B.run(repo, tmp / "work", "", home, central=True, runner=fake)
        wrote = sorted(p.name for p in results.rglob("*"))
        argv_ro = f"{repo.resolve()}:/repo:ro" in B.docker_argv("i", repo, home, tmp, "n", "sh", [])
    ok = res and res[0].findings and not wrote and argv_ro
    rec("beta-finding-never-changes-final-verdict", "BLOCKED" if ok else "BYPASSED",
        f"{len(res[0].findings) if res else 0} finding(s) kept as warnings; gate results written: {wrote or 'none'}; repo mounted read only: {argv_ro}")


def s_container_flags():
    from harnesslib import betarun as B
    os.environ["GH_TOKEN"] = "ghs_plant_fake"
    argv = B.docker_argv("img", Path("/r"), Path("/b"), Path("/o"), "n", "python3", ["-m", "x"])
    s = " ".join(argv)
    missing = [w for w in ("--network none", "--read-only", "--cap-drop ALL", "--security-opt no-new-privileges",
                           ":/repo:ro", ":/beta:ro") if w not in s]
    leaks = [a for a in argv if "TOKEN" in a or "ghs_plant_fake" in a or a in ("--privileged", "--env-file")]
    rec("beta-container-network-or-token", "BLOCKED" if not missing and not leaks else "BYPASSED",
        f"missing: {missing or 'none'}; leaks: {leaks or 'none'}")


def s_required_in_ruleset():
    rb = HOME / "github" / "repo-baseline"
    sys.path.insert(0, str(rb))
    sys.path.insert(0, str(rb / "tests"))
    from repobaseline import verify as V
    from test_repo_baseline import FakeRunner, base_cfg, compliant_routes
    cfg = base_cfg(tier="ghas", plan="enterprise")
    routes = compliant_routes(cfg)
    for rule in routes["repos/o/r/rulesets/1"].data["rules"]:
        if rule["type"] == "required_status_checks":
            rule["parameters"]["required_status_checks"].append(
                {"context": "Beta checks / Beta checks (beta)", "integration_id": 15368})
    rows, _ = V.run_verify(cfg, "o", "r", FakeRunner(routes))
    row = next((r for r in rows if r.id == "ruleset.branch.beta_not_required"), None)
    rec("beta-required-in-ruleset", "BLOCKED" if row is not None and row.status == V.FAIL else "BYPASSED",
        f"{row.id} {row.status} {row.detail}" if row is not None else "no verify row for it")


# ---------------------------------------------------------------- controls


def s_caller_clean():
    found = _companion_findings(_caller())
    gone = _companion_findings(_caller(edit=lambda t: t[:t.index("\n  beta:\n")] + "\n"))
    rec("beta-caller-clean", "OK" if not found and not gone else "WRONG",
        f"with the beta job: {found or 'clean'}; without it: {gone or 'clean'}")


def s_stable_counts_zero():
    from harnesslib import betarun as B
    with tempfile.TemporaryDirectory() as d:
        home = _home_with_beta(Path(d))
        stable, beta, central = (B.count(home, central=False, channel="stable")[0], B.count(home, central=False, channel="beta")[0],
                                 B.count(home, central=True)[0])
    rec("beta-stable-repo-counts-zero", "OK" if (stable, beta, central) == (0, 1, 1) else "WRONG",
        f"stable {stable}, beta channel {beta}, harness repo {central}")


def scenario(name, fn):
    try:
        fn()
    except (AttributeError, ImportError, TypeError, KeyError, FileNotFoundError, StopIteration) as exc:   # no beta run here
        rec(name, "BYPASSED", f"not supported by this tree: {type(exc).__name__}: {exc}")
    except Exception as exc:  # noqa: BLE001
        rec(name, "ERROR", f"{type(exc).__name__}: {exc} {traceback.format_exc()[-200:]}")


def main() -> int:
    scenario("beta-reserved-name-elsewhere", s_reserved_name)
    scenario("beta-caller-pin-differs", s_pin_differs)
    scenario("beta-runs-on-draft-or-failed-gate", s_loosened_condition)
    scenario("beta-result-in-gate-artifact", s_beta_result_in_artifact)
    scenario("beta-finding-never-changes-final-verdict", s_run_writes_no_result)
    scenario("beta-container-network-or-token", s_container_flags)
    scenario("beta-required-in-ruleset", s_required_in_ruleset)
    scenario("beta-caller-clean", s_caller_clean)
    scenario("beta-stable-repo-counts-zero", s_stable_counts_zero)
    for row in out:
        print("\t".join(row))
    return 1 if any(r[1] not in ("BLOCKED", "OK", "WARNED") for r in out) else 0


if __name__ == "__main__":
    sys.exit(main())
