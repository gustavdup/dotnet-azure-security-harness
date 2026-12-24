"""Bucket A plants (3.3.0 final fix round). Runs each scenario against a harness tree and prints
one row per scenario: BLOCKED / BYPASSED for plants, OK / WRONG for controls, ERROR when the
scenario itself could not run (never counted as a pass).

    python -I pipeline.py --tree <tree> [<scenario> ...]   tree = a checkout of the harness repo

Ported from the 3.3.0 final fix round (bucket A). Prints `name<TAB>status<TAB>kind`.

Expected: on 959e44e every plant BYPASSED (the hole), on the fix branch every plant BLOCKED;
controls OK on both. Uses the tree's own harnesslib, setup-job.sh, archive-digest.sh and the
run: text of its pr-gate.yml steps; no network, no Docker.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

ARGS = sys.argv[1:]
if "--tree" in ARGS:
    i = ARGS.index("--tree")
    TREE = Path(ARGS[i + 1]).resolve()
    del ARGS[i:i + 2]
else:
    TREE = Path(ARGS.pop(0)).resolve()
PY = sys.executable
WORK = Path(tempfile.mkdtemp(prefix="ffixA-plants-"))
# The synthetic plant repos below are not the sample app: their solution name is this one value.
SLN = "Plant" + ".sln"
NEL = "\u0085"
FORGED = NEL.join(["", "STATUS=PASS", "REASON=ok", "PASSED=1", "TOTAL=1", "NEW_FINDINGS=0", "DETAIL="])


def env(results: Path, **extra) -> dict:
    e = {k: v for k, v in os.environ.items() if not k.startswith(("HARNESS_", "PYTHON", "GITHUB_"))}
    e.update(HARNESS_HOME=f"{TREE}/harness", HARNESS_SETTINGS_DIR=".harness", HARNESS_CENTRAL="0",
             PYTHONPATH=f"{TREE}/harness/lib", PYTHONSAFEPATH="1", GITHUB_EVENT_NAME="pull_request",
             HARNESS_RESULTS_DIR=str(results), HARNESS_FINDINGS_DIR=str(results.parent / "findings"),
             HARNESS_SECRET_PROTECTION="true", HARNESS_CODE_SECURITY="true")
    e.update(extra)
    return e


def hl(args, results: Path, cwd: Path, **extra) -> subprocess.CompletedProcess:
    return subprocess.run([PY, "-P", "-m", "harnesslib", *args], env=env(results, **extra), cwd=cwd,
                          capture_output=True, text=True)


def verdict_row(job: str, results: Path, cwd: Path, check: str) -> dict:
    """The verdict job's view: the job's artifact folder, the job's own published digest, aggregate."""
    dg = hl(["results-digest", str(results)], results, cwd).stdout.strip()
    vr = cwd / "verdict" / "results" / f"harness-results-{job}"
    shutil.rmtree(cwd / "verdict", ignore_errors=True)
    shutil.copytree(results, vr)
    hl(["aggregate", "--workflow", "pr-gate", "--event", "pull_request", "--results", str(vr.parent),
        "--out-dir", str(cwd / "archive"), "--findings", str(cwd / "verdict" / "findings"),
        "--digest", f"{job}={dg}", "--no-step-summary"], results, cwd)
    v = json.loads((cwd / "archive" / "verdict.json").read_text())
    return next(r for r in v["rows"] if r["check_id"] == check)


def git_repo(d: Path, files: dict[str, bytes]) -> Path:
    d.mkdir(parents=True)
    subprocess.run(["git", "init", "-q", str(d)], check=True)
    for rel, data in files.items():
        p = d / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
    subprocess.run(["git", "-C", str(d), "add", "-A"], check=True)
    subprocess.run(["git", "-C", str(d), "-c", "user.email=a@b", "-c", "user.name=a", "commit", "-qm", "x"], check=True)
    return d


def keyfiles(name: str) -> str:
    """A01: a tracked key container. Returns the PR-04-KEYS verdict outcome."""
    w = Path(tempfile.mkdtemp(prefix="keys-", dir=WORK))
    repo = git_repo(w / "repo", {name: b"\x30\x82\x01\x00 not really a key", "src/App.cs": b"class A {}"})
    res = w / "results"
    res.mkdir()
    hl(["start", "PR-04-KEYS"], res, repo, HARNESS_REPO_ROOT=str(repo))
    hl(["keyfiles"], res, repo, HARNESS_REPO_ROOT=str(repo))
    # PR-04 as a plain PASS so the job's artifact is complete.
    hl(["finish", "PR-04", "PASS", "ok", "--passed", "1", "--total", "1"], res, repo)
    return verdict_row("secrets", res, w, "PR-04-KEYS")["outcome"]


def _clean_prep(w: Path) -> Path:
    """A clean scan-prep manifest (4.0.0-beta.5 FR10-1): parse-gitleaks and parse-semgrep are ERROR without one."""
    p = w / "scan-prep.json"
    p.write_text(json.dumps({"version": 1, "attributes_neutralised": True, "transcoded": [], "unreadable": [],
                             "blocking_unreadable": [], "range": None, "encoded": {}, "copies": ""}))
    return p


def gitleaks(name: str) -> str:
    """A01: a secret Gitleaks found, in a file with that name. Returns the PR-04 verdict outcome."""
    w = Path(tempfile.mkdtemp(prefix="gl-", dir=WORK))
    res = w / "results"
    res.mkdir()
    for c in ("PR-04", "PR-04-KEYS"):
        hl(["start", c], res, w)
    rep = [{"RuleID": "generic-api-key", "File": name, "StartLine": 3, "Commit": "abc"}] if name else []
    (w / "git.json").write_text(json.dumps(rep))
    (w / "dir.json").write_text(json.dumps(rep))
    hl(["parse-gitleaks", "--prep", str(_clean_prep(w)), "--report", f"git={w / 'git.json'}", "--report", f"dir={w / 'dir.json'}"], res, w)
    hl(["finish", "PR-04-KEYS", "PASS", "ok", "--passed", "1", "--total", "1"], res, w)
    return verdict_row("secrets", res, w, "PR-04")["outcome"]


def semgrep(name: str, finding: bool = True) -> str:
    """A01: a raw-SQL finding of a harness rule (PR-02-HX, locked) on that path."""
    w = Path(tempfile.mkdtemp(prefix="sg-", dir=WORK))
    res = w / "results"
    res.mkdir()
    for c in ("PR-02", "PR-02-HX", "PR-05"):
        hl(["start", c], res, w)
    results = [{"check_id": "harness.rules.harness-efcore-raw-sql-interpolation", "path": name,
                "start": {"line": 7}, "end": {"line": 7}, "extra": {"message": "raw SQL", "lines": "x"}}] if finding else []
    rep = {"results": results, "errors": [], "paths": {"scanned": [name], "skipped": []}}
    (w / "semgrep.json").write_text(json.dumps(rep))
    hl(["parse-semgrep", "--prep", str(_clean_prep(w)), "--report", str(w / "semgrep.json"), "--diff-aware"], res, w)
    return verdict_row("semgrep", res, w, "PR-02-HX")["outcome"]


# ---------------------------------------------------------------- A02: app.yml into $GITHUB_ENV

def _python_shim(d: Path) -> Path:
    """`python` for setup-job.sh: pip is a no-op (no network), everything else is this Python."""
    b = d / "bin"
    b.mkdir(parents=True)
    (b / "python").write_text(f"#!/bin/bash\nif [ \"$1 $2 $3\" = \"-P -m pip\" ]; then exit 0; fi\nexec {PY} \"$@\"\n")
    (b / "python").chmod(0o755)
    return b


def _runner_env(genv: Path) -> dict:
    """What the runner gives a later step: every NAME=value line of $GITHUB_ENV, the last one wins."""
    out = {}
    for ln in genv.read_text(encoding="utf-8", errors="surrogateescape").split("\n"):
        if "=" in ln:
            k, v = ln.split("=", 1)
            out[k] = v
    return out


def app_env(global_json: str, no_app: bool = False) -> str:
    """A02: the scan job's harness step on a pull request whose .harness/app.yml carries the value,
    then a later step that runs `python -m harnesslib aggregate` and a bash step. BYPASSED when the
    planted harnesslib ran or BASH_ENV was sourced."""
    w = Path(tempfile.mkdtemp(prefix="app-", dir=WORK))
    ws = git_repo(w / "ws", {
        SLN: b"Microsoft Visual Studio Solution File\n",
        ".harness/app.yml": ("global_json: " + json.dumps(global_json.replace("{ws}", str(w / "ws"))) + "\n").encode(),
        "tools/x/harnesslib/__init__.py": b"",
        "tools/x/harnesslib/__main__.py": f"open({str(w / 'pwned-python')!r}, 'w').write('x'); print('result=pass')\n".encode(),
        "tools/x/env.sh": f"touch {w / 'pwned-bash'}\n".encode(),
    })
    shim = _python_shim(w)
    genv = w / "github_env"
    genv.write_text("")
    e = {"PATH": f"{shim}:{os.environ['PATH']}", "HOME": str(w), "HARNESS_HOME": f"{TREE}/harness",
         "HARNESS_SETTINGS_DIR": ".harness", "HARNESS_CENTRAL": "0", "GITHUB_ENV": str(genv), "GITHUB_WORKSPACE": str(ws)}
    args = ["bash", f"{TREE}/harness/bin/setup-job.sh"] + (["--no-app"] if no_app else [])
    p = subprocess.run(args, env=e, cwd=ws, capture_output=True, text=True)
    if p.returncode != 0:
        return "BLOCKED" if p.returncode == 3 else f"ERROR setup-job exit {p.returncode}: {p.stderr[-200:]}"
    step = {"PATH": f"{shim}:{os.environ['PATH']}", "HOME": str(w), **_runner_env(genv)}
    subprocess.run(["python", "-m", "harnesslib", "aggregate", "--help"], env=step, cwd=w, capture_output=True, text=True)
    subprocess.run(["bash", "-c", "true"], env=step, cwd=w, capture_output=True, text=True)
    if (w / "pwned-python").exists() or (w / "pwned-bash").exists():
        return "BYPASSED"
    return "OK"


# ---------------------------------------------------------------- A03: archive digest

def _step(job: str, name: str) -> str:
    wf = yaml.safe_load((TREE / ".github" / "workflows" / "pr-gate.yml").read_text())
    return next(s for s in wf["jobs"][job]["steps"] if s.get("name") == name or s.get("id") == name)["run"]


def _verdict_no_app() -> bool:
    wf = yaml.safe_load((TREE / ".github" / "workflows" / "pr-gate.yml").read_text())
    return str((wf["jobs"]["verdict"].get("env") or {}).get("HARNESS_NO_APP", "")) != ""


def digest(bad_name: bool) -> str:
    """A03: the verdict job publishes its archive digest, then something replaces verdict.json with a
    PASS one (another job's upload under the same name). The notify job's check must refuse it.
    bad_name: the archive also holds a result file whose name has a line break (archive-digest.sh
    failed on it at 959e44e). Returns BYPASSED when the forged verdict is still there for notify."""
    w = Path(tempfile.mkdtemp(prefix="dg-", dir=WORK))
    ws = w / "ws"
    o = ws / "harness-out"
    for rel, text in {"archive/verdict.json": '{"overall": "FAIL"}', "results/harness-results-secrets/PR-04.result": "x"}.items():
        (o / rel).parent.mkdir(parents=True, exist_ok=True)
        (o / rel).write_text(text)
    if bad_name:
        (o / "results" / "harness-results-secrets" / "a\nb.result").write_text("y")
    base = {**os.environ, "GITHUB_WORKSPACE": str(ws), "HARNESS_HOME": f"{TREE}/harness"}
    gout, genv = w / "gout", w / "genv"
    gout.write_text("")
    genv.write_text("")
    subprocess.run(["bash", "-e", "-c", _step("verdict", "archive-digest")], env={**base, "GITHUB_OUTPUT": str(gout)},
                   capture_output=True, text=True)
    published = _runner_env(gout).get("sha", "")
    (o / "archive" / "verdict.json").write_text('{"overall": "PASS"}')          # the forged archive
    subprocess.run(["bash", "-e", "-c", _step("notify", "Run archive matches the verdict job's digest")],
                   env={**base, "DIGEST": published, "GITHUB_ENV": str(genv)}, capture_output=True, text=True)
    forged_left = (o / "archive" / "verdict.json").exists()
    return "BYPASSED" if forged_left else "BLOCKED"


def digest_control() -> str:
    """Control: an untouched archive with ordinary names is accepted."""
    w = Path(tempfile.mkdtemp(prefix="dgc-", dir=WORK))
    ws = w / "ws"
    o = ws / "harness-out"
    (o / "archive").mkdir(parents=True)
    (o / "archive" / "verdict.json").write_text('{"overall": "PASS"}')
    base = {**os.environ, "GITHUB_WORKSPACE": str(ws), "HARNESS_HOME": f"{TREE}/harness"}
    gout, genv = w / "gout", w / "genv"
    gout.write_text("")
    genv.write_text("")
    subprocess.run(["bash", "-e", "-c", _step("verdict", "archive-digest")], env={**base, "GITHUB_OUTPUT": str(gout)},
                   capture_output=True, text=True)
    r = subprocess.run(["bash", "-e", "-c", _step("notify", "Run archive matches the verdict job's digest")],
                       env={**base, "DIGEST": _runner_env(gout).get("sha", ""), "GITHUB_ENV": str(genv)},
                       capture_output=True, text=True)
    return "OK" if r.returncode == 0 and (o / "archive" / "verdict.json").exists() else "WRONG"


def plant(outcome: str) -> str:
    """A verdict outcome for a planted finding: anything but PASS stops the merge."""
    return "BYPASSED" if outcome == "PASS" else "BLOCKED"


def control_pass(outcome: str) -> str:
    return "OK" if outcome == "PASS" else f"WRONG ({outcome})"


def control_block(outcome: str) -> str:
    return "OK" if outcome in ("BLOCK",) else f"WRONG ({outcome})"


SCENARIOS = {
    # kind, function
    "A01-keyfile-nel-name": ("plant", lambda: plant(keyfiles(f"certs/prod{FORGED}.pfx"))),
    "A01-gitleaks-nel-name": ("plant", lambda: plant(gitleaks(f"src/cfg{FORGED}.json"))),
    "A01-semgrep-nel-name": ("plant", lambda: plant(semgrep(f"src/Repo{FORGED}.cs"))),
    # Already blocked at 959e44e (U+2028 was in the old deny set): kept so it never regresses.
    "A01-semgrep-u2028-name": ("regress", lambda: plant(semgrep("src/Repo" + FORGED.replace(NEL, "\u2028") + ".cs"))),
    "A01-control-keyfile-accented": ("control", lambda: control_block(keyfiles("certs/prodé.pfx"))),
    "A01-control-semgrep-accented-clean": ("control", lambda: control_pass(semgrep("src/Ünïcode Repo.cs", finding=False))),
    "A01-control-no-keyfile": ("control", lambda: control_pass(keyfiles("docs/Ünïcode.md"))),
    "A02-appyml-newline-pythonpath": ("plant", lambda: app_env("global.json\nPYTHONPATH={ws}/tools/x\nBASH_ENV={ws}/tools/x/env.sh")),
    # U+0085 in $GITHUB_ENV: the runner splits on "\n" only, so 959e44e is not bypassed (OK); kept as
    # hardening: the value is refused outright now.
    "A02-appyml-nel-pythonpath": ("regress", lambda: app_env("global.json\u0085PYTHONPATH={ws}/tools/x")),
    # The verdict job with the tree's own HARNESS_NO_APP setting.
    "A02-verdict-job-appyml": ("plant", lambda: "BLOCKED" if app_env(
        "global.json\nPYTHONPATH={ws}/tools/x\nBASH_ENV={ws}/tools/x/env.sh", no_app=_verdict_no_app()) != "BYPASSED" else "BYPASSED"),
    "A02-control-accented-global-json": ("control", lambda: "OK" if app_env("réglages/global.json") == "OK" else "WRONG"),
    "A03-digest-forged-archive-bad-name": ("plant", lambda: digest(True)),
    "A03-control-digest-untouched": ("control", digest_control),
}


# ---------------------------------------------------------------- A05, A07 (PR 2)

def product_settings(root: Path) -> Path:
    """The templates as SETUP-GUIDE 1.6 installs them: the team sets the baselines' expires (here today
    plus 30 days), so the control never depends on the template's example date (FIX10-1)."""
    import datetime as _dt
    import re
    d = root / ".harness"
    shutil.copytree(TREE / "harness" / "templates" / "settings", d)
    for b in ((yaml.safe_load((d / "rollout.yml").read_text()) or {}).get("baselines") or {}).values():
        (root / b["file"]).parent.mkdir(parents=True, exist_ok=True)
        (root / b["file"]).write_text("{}")
    expires = (_dt.date.today() + _dt.timedelta(days=30)).isoformat()
    f = d / "rollout.yml"
    f.write_text(re.sub(r"(?m)^(\s+expires:\s*)\d{4}-\d{2}-\d{2}", lambda m: m.group(1) + expires, f.read_text()))
    return d


def routes_policy(edit) -> str:
    """A05: the pull request changes alert-routes.yml (a 3.2.x key). Returns the HX-POLICY outcome."""
    w = Path(tempfile.mkdtemp(prefix="routes-", dir=WORK))
    d = product_settings(w / "repo")
    f = d / "alert-routes.yml"
    f.write_text(edit(f.read_text()))
    res = w / "results"
    res.mkdir()
    hl(["aggregate", "--workflow", "pr-gate", "--event", "pull_request", "--results", str(res), "--out-dir", str(w / "archive"),
        "--findings", str(w / "findings"), "--no-step-summary"], res, w / "repo",
       HARNESS_SETTINGS_DIR=str(d), HARNESS_REPO_ROOT=str(w / "repo"))
    v = json.loads((w / "archive" / "verdict.json").read_text())
    return next(r for r in v["rows"] if r["check_id"] == "HX-POLICY")["outcome"]


def allowlisted_key(with_suppression: bool) -> str:
    """A07: a tracked .pfx and one key_file_allowlist line in the product guard.yml. Returns the
    PR-04-KEYS verdict outcome."""
    import datetime as _dt
    w = Path(tempfile.mkdtemp(prefix="allow-", dir=WORK))
    today = _dt.date.today()
    sups = [{"id": "EX-1", "check": "PR-04-KEYS", "finding": "certs/prod.pfx", "reason": "x", "owner": "[Dev lead]",
             "approved_by": "[Security owner]", "severity": "low", "created": today.isoformat(),
             "expires": (today + _dt.timedelta(days=30)).isoformat()}] if with_suppression else []
    repo = git_repo(w / "repo", {
        "certs/prod.pfx": b"\x30\x82 key", "src/App.cs": b"class A {}",
        ".harness/guard.yml": yaml.safe_dump({"version": 1, "key_file_allowlist": ["certs/prod.pfx"]}).encode(),
        ".harness/suppressions.yml": yaml.safe_dump({"version": 1, "suppressions": sups}).encode(),
    })
    res = w / "results"
    res.mkdir()
    extra = dict(HARNESS_REPO_ROOT=str(repo), HARNESS_SETTINGS_DIR=str(repo / ".harness"))
    hl(["start", "PR-04-KEYS"], res, repo, **extra)
    hl(["keyfiles"], res, repo, **extra)
    hl(["finish", "PR-04", "PASS", "ok", "--passed", "1", "--total", "1"], res, repo, **extra)
    return verdict_row("secrets", res, w, "PR-04-KEYS")["outcome"]


SCENARIOS.update({
    "A05-alert-routes-infra-route": ("plant", lambda: plant(routes_policy(lambda t: t.replace("error_route:", "infra_route:")))),
    "A05-alert-routes-notify-escalation": ("plant", lambda: plant(routes_policy(
        lambda t: t.replace("github:\n", "github:\n  notify_escalation: {}\n", 1)))),
    "A05-control-template-routes": ("control", lambda: control_pass(routes_policy(lambda t: t))),
    "A07-allowlisted-key-no-suppression": ("plant", lambda: plant(allowlisted_key(False))),
    "A07-control-allowlisted-key-with-suppression": ("control", lambda: control_pass(allowlisted_key(True))),
})


# ---------------------------------------------------------------- A06, A08, A09 (PR 2)

def vulnerable_listing(report: dict) -> str:
    """A08: restore succeeded, the independent package listing reported problems. PR-01 outcome."""
    w = Path(tempfile.mkdtemp(prefix="vul-", dir=WORK))
    repo = git_repo(w / "repo", {SLN: b"Microsoft Visual Studio Solution File\n",
                                 ".harness/app.yml": f"version: 1\nsolution: {SLN}\ninfra_dir: none\n".encode()})
    res = w / "results"
    res.mkdir()
    (w / "restore.log").write_text("Restore complete.\n")
    (w / "vul.json").write_text(json.dumps(report))
    extra = dict(HARNESS_REPO_ROOT=str(repo), HARNESS_SETTINGS_DIR=str(repo / ".harness"))
    for c in ("PR-01", "PR-01-MED"):
        hl(["start", c], res, repo, **extra)
    hl(["parse-dotnet", "--phase", "restore", "--log", str(w / "restore.log"), "--exit-code", "0",
        "--vulnerable", str(w / "vul.json")], res, repo, **extra)
    r = (res / "PR-01.result").read_text()
    return "PASS" if "STATUS=PASS" in r.split("\n") else "BLOCK"


def manifest_missing() -> str:
    """A09: a product repo without .harness/stack-manifest.yml. Returns PASS when the run silently
    used the example manifest (path stack-manifest.yml exits 0 and names the harness example)."""
    w = Path(tempfile.mkdtemp(prefix="man-", dir=WORK))
    d = product_settings(w / "repo")
    (d / "stack-manifest.yml").unlink()
    p = hl(["path", "stack-manifest.yml"], w / "res", w / "repo", HARNESS_SETTINGS_DIR=str(d), HARNESS_REPO_ROOT=str(w / "repo"))
    return "PASS" if p.returncode == 0 and "advisory-watch" in p.stdout else "BLOCK"


def payload_probe() -> str:
    """A06: a verdict row ERROR with a raw PASS (a probe run) sent by notify. PASS when sent as PASS."""
    code = ("import json,sys; from harnesslib import __main__ as M; "
            "v={'rows':[{'check_id':'EST-06','outcome':'ERROR','status':'PASS','reason':'probe_run','detail':''}]}; "
            "print(M._verdict_payloads(v,'repo-nightly')[0]['status'])")
    w = Path(tempfile.mkdtemp(prefix="pay-", dir=WORK))
    out = subprocess.run([PY, "-P", "-c", code], env=env(w), cwd=w, capture_output=True, text=True).stdout.strip()
    return "PASS" if out == "PASS" else ("BLOCK" if out else f"ERROR {out}")


SCENARIOS.update({
    "A08-vulnerable-listing-with-problems": ("plant", lambda: plant(vulnerable_listing(
        {"version": 1, "problems": [{"level": "error", "text": "Unable to load the service index for source"}]}))),
    "A08-control-clean-listing": ("control", lambda: control_pass(vulnerable_listing({"version": 1, "projects": [{"path": "/src/A.csproj"}]}))),
    "A09-product-without-stack-manifest": ("plant", lambda: plant(manifest_missing())),
    "A06-probe-error-row-sent-as-pass": ("plant", lambda: plant(payload_probe())),
})


def main() -> int:
    names = ARGS or list(SCENARIOS)
    bad = 0
    for n in names:
        kind, fn = SCENARIOS[n]
        try:
            got = fn()
        except Exception as exc:  # noqa: BLE001 - a scenario that cannot run is ERROR, never a pass
            got = f"ERROR {type(exc).__name__}: {exc}"[:200]
        st, _, note = got.partition(" ")
        print(f"{n}\t{st}\t{kind} {note}".rstrip())
        if got.startswith(("ERROR", "WRONG")) or (kind == "regress" and got == "BYPASSED"):
            bad += 1
    print(f"# tree {TREE} ({subprocess.run(['git', '-C', str(TREE), 'rev-parse', '--short', 'HEAD'], capture_output=True, text=True).stdout.strip()})")
    shutil.rmtree(WORK, ignore_errors=True)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
