"""3.3.1 group L: the live tier (harness/validate/live).

- T3: the drill judge proves the planted reason from the run's verdict.json (ids matched whole,
  BLOCK vs ERROR told apart); the comment is only a second check, read above "All checks".
- Item 23: drills.sh --confirm-once prints the whole plan and asks once on /dev/tty; no terminal
  (or no yes) runs nothing and ends INCOMPLETE (exit 4).
- T4: a tier with a held or skipped step, or nothing passed, exits 4 (INCOMPLETE), never 0.
- AZ-9 and item 19: azure.sh checks every expected repo, collector markers and every rule, and
  says --workspace takes the workspace name.
"""
from __future__ import annotations

import json
import os
import pty
import re
import select
import subprocess
import sys
import textwrap
import time
from pathlib import Path

import pytest

HARNESS = Path(__file__).resolve().parent.parent
LIVE = HARNESS / "validate" / "live"
sys.path.insert(0, str(LIVE))

import drill_judge as dj  # noqa: E402
from harnesslib import prcomment as pc  # noqa: E402

SHA = "a1b2c3d4" * 5   # a fake 40-character head commit, built so no secret scanner rule sees a token
RUN = "777"


def verdict(rows: dict[str, str], overall: str = "FAIL", **extra) -> dict:
    """A pr-gate verdict.json with one row per check id: {check_id: outcome}."""
    rs = []
    for cid, outcome in rows.items():
        r = {"check_id": cid, "outcome": outcome, "status": {"BLOCK": "FAIL", "ERROR": "ERROR"}.get(outcome, "PASS"),
             "reason": {"BLOCK": "new_findings", "ERROR": "build_failed"}.get(outcome, "ok"), "name": cid,
             "mode": "block", "findings": []}
        r.update(extra.get(cid, {}))
        rs.append(r)
    # commit is the pull request's merge commit (GITHUB_SHA), not its head: the judge ties by run id
    return {"workflow": "pr-gate", "overall": overall, "commit": "9" * 40, "run_id": f"{RUN}-1", "event": "pull_request",
            "harness_version": "3.3.1", "rows": rs}


def comment(v: dict, run_id: str = "777") -> str:
    """The comment the gate would post for this verdict (the real renderer)."""
    hints = pc.Hints.load(HARNESS / "config" / "fix-hints.yml")
    return pc.render(v, hints, pc.Context(head_sha=SHA, run_url=f"https://github.com/o/app/actions/runs/{run_id}"))


ALL_PASS = {"PR-01": "PASS", "PR-01-CA": "PASS", "PR-02": "PASS", "PR-02-HX": "PASS", "PR-04": "PASS",
            "PR-04-KEYS": "PASS", "PR-06": "PASS", "HX-RESULTS": "PASS"}


# ------------------------------------------------------------------------------ T3: the judge

def test_red_for_another_reason_is_not_proof():
    """PR-02 passed and PR-06 blocked: FAIL:PR-02 is a FAIL, though the run is red and the comment's
    All checks table names PR-02 (the 3.3.0 judge passed this)."""
    v = verdict({**ALL_PASS, "PR-06": "BLOCK"})
    body = comment(v)
    assert "PR-02" in body          # the old substring check would have matched
    ok, why = dj.judge("FAIL:PR-02", "FAILURE", v, body, RUN)
    assert not ok and "PR-02: PASS (expected BLOCK)" in why and "PR-06=BLOCK" in why


def test_pr04_is_not_pr04_keys():
    v = verdict({**ALL_PASS, "PR-04-KEYS": "BLOCK"})
    ok, why = dj.judge("FAIL:PR-04", "FAILURE", v, comment(v), RUN)
    assert not ok and "PR-04: PASS" in why
    v = verdict({**ALL_PASS, "PR-04-KEYS": "BLOCK"})
    assert dj.judge("FAIL:PR-04-KEYS", "FAILURE", v, comment(v), RUN)[0]


def test_comment_must_name_the_id_whole_in_blocking():
    """verdict.json says PR-04 BLOCK but the comment's Blocking part names only PR-04-KEYS: FAIL."""
    v = verdict({**ALL_PASS, "PR-04": "BLOCK", "PR-04-KEYS": "BLOCK"})
    body = comment(v)
    assert dj.judge("FAIL:PR-04", "FAILURE", v, body, RUN)[0]
    trimmed = body.replace("<sub>PR-04</sub>", "<sub>PR-0X</sub>")
    ok, why = dj.judge("FAIL:PR-04", "FAILURE", v, trimmed, RUN)
    assert not ok and "comment does not name PR-04 under Blocking" in why


def test_error_expectation_needs_outcome_error():
    """ERROR:PR-01-CA: a BLOCK (or any red) is not an ERROR."""
    v = verdict({**ALL_PASS, "PR-01-CA": "BLOCK"})
    ok, why = dj.judge("ERROR:PR-01-CA", "FAILURE", v, comment(v), RUN)
    assert not ok and "PR-01-CA: BLOCK (expected ERROR)" in why
    v = verdict({**ALL_PASS, "PR-01-CA": "ERROR", "PR-06": "ERROR"}, overall="ERROR")
    ok, why = dj.judge("ERROR:PR-01-CA,PR-06", "FAILURE", v, comment(v), RUN)
    assert ok, why
    # and an ERROR row is not a FAIL:<id> either
    assert not dj.judge("FAIL:PR-06", "FAILURE", v, comment(v), RUN)[0]


def test_tampered_results_named_by_the_seal_section():
    v = verdict({**ALL_PASS, "HX-RESULTS": "BLOCK"}, **{"HX-RESULTS": {"reason": "results_changed_after_seal"}})
    body = comment(v)
    assert "Results changed after they were sealed" in body
    assert dj.judge("FAIL:HX-RESULTS", "FAILURE", v, body, RUN)[0]


def test_no_archive_wrong_commit_or_green_job_never_pass():
    v = verdict({**ALL_PASS, "PR-04": "BLOCK"})
    body = comment(v)
    assert not dj.judge("FAIL:PR-04", "FAILURE", None, body, RUN)[0]
    assert not dj.judge("FAIL:PR-04", "FAILURE", {**v, "workflow": "repo-nightly"}, body, RUN)[0]
    ok, why = dj.judge("FAIL:PR-04", "FAILURE", v, body, "778")
    assert not ok and "from run 777, not the gate run 778" in why
    assert not dj.judge("FAIL:PR-04", "SUCCESS", v, body, RUN)[0]
    assert not dj.judge("FAIL:PR-04", "FAILURE", v, None, RUN)[0]
    assert not dj.judge("FAIL:PR-04", "TIMEOUT", v, body, RUN)[0]


def test_control_and_draft():
    v = verdict(ALL_PASS, overall="PASS")
    assert dj.judge("PASS", "SUCCESS", v, comment(v), RUN)[0]
    assert not dj.judge("PASS", "FAILURE", v, comment(v), RUN)[0]
    bad = verdict({**ALL_PASS, "PR-01-CA": "ERROR"}, overall="ERROR")
    assert not dj.judge("PASS", "SUCCESS", bad, comment(bad), RUN)[0]
    d = verdict({**ALL_PASS, "PR-04": "BLOCK"})
    assert dj.judge("DRAFT-FAIL:PR-04", "FAILURE", d, comment(d), RUN)[0]


def test_hint_text_mentioning_an_id_does_not_count():
    body = "\n".join(["**Blocking**", "", "| Check | What | Where | Fix |", "|---|---|---|---|",
                      "| Unit tests <sub>PR-06</sub> | failed | | see PR-02 and PR-04 |", "",
                      "**All checks** (1 passed of 2)", "| Injection <sub>PR-02</sub> | ok |"])
    v = verdict({**ALL_PASS, "PR-02": "BLOCK", "PR-06": "BLOCK"})
    ok, why = dj.judge("FAIL:PR-02", "FAILURE", v, body, RUN)
    assert not ok and "comment does not name PR-02" in why
    assert dj.judge("FAIL:PR-06", "FAILURE", v, body, RUN)[0]


def test_judge_cli(tmp_path):
    v = verdict({**ALL_PASS, "PR-06": "BLOCK"})
    (tmp_path / "v.json").write_text(json.dumps(v))
    (tmp_path / "c.md").write_text(comment(v))
    run = lambda exp: subprocess.run([sys.executable, str(LIVE / "drill_judge.py"), "--id", "D08", "--expect", exp,
                                      "--conclusion", "FAILURE", "--run-id", RUN, "--verdict", str(tmp_path / "v.json"),
                                      "--comment", str(tmp_path / "c.md")], capture_output=True, text=True)
    r = run("FAIL:PR-06")
    assert r.returncode == 0 and r.stdout.startswith("PASS D08: "), r.stdout
    r = run("FAIL:PR-02")
    assert r.returncode == 1 and r.stdout.startswith("FAIL D08: "), r.stdout
    r = subprocess.run([sys.executable, str(LIVE / "drill_judge.py"), "--expect", "FAIL:PR-06", "--conclusion",
                        "FAILURE", "--verdict", str(tmp_path / "missing.json")], capture_output=True, text=True)
    assert r.returncode == 1 and "no readable pr-gate verdict.json" in r.stdout
    assert subprocess.run([sys.executable, str(LIVE / "drill_judge.py"), "--expect", "MAYBE", "--conclusion", "X"],
                          capture_output=True).returncode == 2


def test_drills_sh_uses_the_judge_not_a_comment_grep():
    t = (LIVE / "drills.sh").read_text()
    assert 'grep -q "$x" <<<"$body"' not in t and "tail -c 60000" not in t
    assert "drill_judge.py" in t and 'harness-run-pr-gate-$run' in t
    assert "statusCheckRollup" not in t      # the conclusion comes from the Actions jobs, not a check a PR can post


def test_judge_runs_on_python_39_syntax():
    """drills.sh runs the system python3 (3.9 on macOS): no 3.10+ syntax evaluated at import."""
    src = (LIVE / "drill_judge.py").read_text()
    assert "from __future__ import annotations" in src
    compile(src, "drill_judge.py", "exec", flags=0, dont_inherit=True)


# ------------------------------------------------------------------------------ common.sh: T4 and confirm-once

def bash(script: str, *, cwd: Path, env_extra: dict | None = None) -> subprocess.CompletedProcess:
    """Run a bash snippet with no controlling terminal (a new session), stdin "yes" piped in."""
    env = {**os.environ, "LOG": str(cwd / "live.log"), **(env_extra or {})}
    return subprocess.run(["bash", "-c", f'. "{LIVE}/common.sh"\n' + textwrap.dedent(script)], input="yes\nyes\n",
                          capture_output=True, text=True, cwd=cwd, env=env, start_new_session=True, timeout=60)


@pytest.mark.parametrize("script,code,word", [
    ("MODE=read-only; result PASS a; finish T", 0, "PASS:"),
    ("MODE=read-only; result PASS a; result FAIL b; finish T", 1, "FAIL:"),
    ("MODE=execute; result PASS a; result HELD b; finish T", 4, "INCOMPLETE"),
    ("MODE=read-only; finish T", 4, "INCOMPLETE"),                       # nothing passed
    ("MODE=execute; rw 'push' touch pushed; result PASS a; finish T", 4, "INCOMPLETE"),   # held: no terminal
    ("MODE=execute; manual 'look at it'; result PASS a; finish T", 4, "INCOMPLETE"),
    ("finish T", 0, "DRY RUN"),
])
def test_finish_exit_codes(tmp_path, script, code, word):
    r = bash(script, cwd=tmp_path)
    assert r.returncode == code, r.stdout + r.stderr
    assert word in r.stdout
    assert not (tmp_path / "pushed").exists()


def test_confirm_once_without_terminal_holds_everything(tmp_path):
    """stdin says yes twice, but there is no terminal: nothing runs, held, INCOMPLETE, exit 4."""
    r = bash("""
        MODE=execute
        plan_step "make a" "create file a"; plan_step "make b" "create file b"
        if confirm_plan "test plan"; then rw "make a" touch a; rw "make b" touch b; fi
        finish T
    """, cwd=tmp_path)
    assert r.returncode == 4, r.stdout + r.stderr
    assert "INCOMPLETE" in r.stdout and "no terminal" in r.stdout
    assert "create file a" in r.stderr and "create file b" in r.stderr     # the whole plan was printed
    assert not (tmp_path / "a").exists() and not (tmp_path / "b").exists()


def run_on_pty(script: str, answers: list[str], cwd: Path, timeout: float = 30) -> tuple[int, str]:
    """Run a bash snippet with a real terminal (pty); type each answer when a prompt appears."""
    pid, fd = pty.fork()
    if pid == 0:  # child: the pty is its controlling terminal
        os.chdir(cwd)
        os.environ["LOG"] = str(cwd / "live.log")
        os.execvp("bash", ["bash", "-c", f'. "{LIVE}/common.sh"\n' + textwrap.dedent(script)])
    out, pending, end = b"", list(answers), time.time() + timeout
    asked = 0
    while time.time() < end:
        r, _, _ = select.select([fd], [], [], 0.2)
        if r:
            try:
                chunk = os.read(fd, 4096)
            except OSError:
                break
            if not chunk:
                break
            out += chunk
        prompts = out.count(b"Type yes") + out.count(b"type yes")
        if prompts > asked and pending:
            os.write(fd, (pending.pop(0) + "\n").encode())
            asked = prompts
    _, status = os.waitpid(pid, 0)
    return os.waitstatus_to_exitcode(status) if hasattr(os, "waitstatus_to_exitcode") else status >> 8, out.decode(errors="replace")


PLAN_SCRIPT = """
    MODE=execute
    plan_step "make a" "create file a"; plan_step "close drill pull request #* without merging" "close every drill pull request"
    if confirm_plan "test plan"; then
      rw "make a" touch a
      rw "close drill pull request #12 without merging" touch closed12
      rw "make c (not in the plan)" touch c
    fi
    result PASS done
    finish T
"""


def test_confirm_once_yes_on_the_terminal_asks_once(tmp_path):
    code, out = run_on_pty(PLAN_SCRIPT, ["yes", "no"], tmp_path)
    assert (tmp_path / "a").exists() and (tmp_path / "closed12").exists()
    assert out.count("asked once for the whole plan") == 1
    # a step the plan does not name still asks on its own (answered no: held)
    assert out.count("OWNER STEP: make c") == 1 and not (tmp_path / "c").exists()
    assert code == 4, out


def test_confirm_once_anything_but_yes_runs_nothing(tmp_path):
    code, out = run_on_pty(PLAN_SCRIPT, ["y"], tmp_path)
    assert code == 4, out
    assert not any((tmp_path / f).exists() for f in ("a", "closed12", "c"))
    assert "INCOMPLETE" in out


# ------------------------------------------------------------------------------ drills.sh --confirm-once

@pytest.fixture
def stub_path(tmp_path):
    """gh, git and az stubs that record every call (nothing reaches GitHub or Azure)."""
    d = tmp_path / "bin"
    d.mkdir()
    for tool in ("gh", "git"):
        (d / tool).write_text(f'#!/bin/sh\necho "{tool} $*" >> "{tmp_path}/calls.txt"\n')
        (d / tool).chmod(0o755)
    return d


def test_drills_confirm_once_no_terminal_changes_nothing(tmp_path, stub_path):
    env = {**os.environ, "PATH": f"{stub_path}:{os.environ['PATH']}", "LOG": str(tmp_path / "live.log"), "TMPDIR": str(tmp_path)}
    r = subprocess.run(["bash", str(LIVE / "drills.sh"), "--repo", "o/app", "--execute", "--confirm-once"], input="yes\n",
                       capture_output=True, text=True, env=env, start_new_session=True, timeout=60)
    assert r.returncode == 4, r.stdout + r.stderr
    assert "INCOMPLETE" in r.stdout
    assert not (tmp_path / "calls.txt").exists()         # no clone, push or pull request
    plan = r.stderr
    for i in range(1, 19):
        assert f"D{i:02d}: push drill/" in plan, f"D{i:02d} missing from the plan"
    assert "mark that pull request ready" in plan and "R4: dispatch repo-nightly.yml" in plan
    assert "close every drill pull request" in plan and "delete every drill/*-" in plan


def test_drills_dry_run_confirm_once_prints_the_plan_and_exits_0(tmp_path, stub_path):
    env = {**os.environ, "PATH": f"{stub_path}:{os.environ['PATH']}", "LOG": str(tmp_path / "live.log")}
    r = subprocess.run(["bash", str(LIVE / "drills.sh"), "--repo", "o/app", "--only", "D02", "--confirm-once"],
                       capture_output=True, text=True, env=env, start_new_session=True, timeout=60)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "PLAN: T3 drills on o/app" in r.stderr and "D02: push drill/secret-" in r.stderr and "D05" not in r.stderr.split("PLAN:")[1].split("\n\n")[0]


def test_drill_plan_patterns_cover_the_steps_they_name():
    """Each rw "why" in drills.sh that the plan should cover matches a plan pattern (same STAMP)."""
    t = (LIVE / "drills.sh").read_text()
    for why in ('rw "push $b to $REPO with throwaway values"', 'rw "open a drill pull request from $b on $REPO"',
                'rw "mark drill pull request #$pr ($b) ready for review"', 'rw "close drill pull request #$pr without merging"',
                'rw "delete drill branch $b"', 'rw "dispatch the nightly on the test repo"', 'rw "clone the test repo"'):
        assert why in t, why
    r = subprocess.run(["bash", "-c", f'''
        set -u; . "{LIVE}/common.sh"; STAMP=202601010000; REPO=o/app; br=secret; b=drill/$br-$STAMP; pr=12
        plan_step "push drill/$br-$STAMP to $REPO with throwaway values" x
        plan_step "open a drill pull request from drill/$br-$STAMP on $REPO" x
        plan_step "mark drill pull request #* (drill/$br-$STAMP) ready for review" x
        plan_step "close drill pull request #* without merging" x
        plan_step "delete drill branch drill/*-$STAMP" x
        for w in "push $b to $REPO with throwaway values" "open a drill pull request from $b on $REPO" \\
                 "mark drill pull request #$pr ($b) ready for review" "close drill pull request #$pr without merging" \\
                 "delete drill branch $b"; do plan_covers "$w" || {{ echo "NOT COVERED: $w"; exit 1; }}; done
        plan_covers "push drill/secret-$STAMP to other/repo with throwaway values" && {{ echo "other repo covered"; exit 1; }}
        plan_covers "delete drill branch main" && {{ echo "main covered"; exit 1; }}
        exit 0'''], capture_output=True, text=True, env={**os.environ, "LOG": os.devnull})
    assert r.returncode == 0, r.stdout + r.stderr


# ------------------------------------------------------------------------------ azure.sh: AZ-9, item 19, 3.4.0 parts

AZ_STUB = r"""#!/usr/bin/env python3
import json, os, sys
d = os.environ["AZ_CANNED"]
a = " ".join(sys.argv[1:])
def out(name, default="[]"):
    p = os.path.join(d, name)
    sys.stdout.write(open(p).read() if os.path.exists(p) else default)
open(os.path.join(d, "calls.txt"), "a").write(a.replace("\n", " ") + "\n")
if "workspace show" in a: print("00000000-0000-0000-0000-000000000000")
elif "deployment group list" in a: out("deployments.json")
elif "deployment group show" in a: out("drift.json", "null")
elif "resource list" in a: out("resources.json")
elif "scheduled-query list" in a: out("rules.json")
elif "metrics alert list" in a: out("metric.json")
elif "action-group list" in a: out("groups.json")
elif "activity-log alert list" in a: out("actlog.json")
elif "extension show" in a: print("{}")
elif "graph query" in a: print('{"data": []}')
elif "log-analytics query" in a:
    q = sys.argv[sys.argv.index("--analytics-query") + 1]
    out("a1.json" if "RecordType == 'check' and workflow in" in q else "a2.json" if "inbox_snapshot" in q
        else "est08.json" if "EST-08" in q else "none.json")
else: out("none.json")
"""

QUESTIONS = json.loads((HARNESS / "azure" / "setup-questions.json").read_text())
RULES = QUESTIONS["rules"]
STEM = "harness-test"
DRILL_RG = "rg-" + "harness-drill"   # a throwaway group name, built so the leak scan sees no literal


def rules_json(expected: list[str], daily: list[str] = (), disabled: str = "", estate_repo: str = "",
               parts=("core", "github", "estate", "estate_on_request"), drop=()) -> list[dict]:
    """The scheduled query rules az lists (rules.core, rules.github, rules.estate of setup-questions.json):
    the missed-run rules carry the expected list as deployed (workflow keys repo-watch, repo-nightly)."""
    out = []
    metric = {"teams-run-failed", "escalation-run-failed"}
    for part in parts:
        for suffix in RULES[part]:
            if suffix in metric or suffix == "w4c-activity-export-changed" or suffix in drop:
                continue
            q = "HarnessResults_CL"
            if suffix in ("repo-watch-missed", "repo-nightly-missed"):
                wf = "repo-watch" if suffix.startswith("advisory") else "repo-nightly"
                q = (f'union (HarnessResults_CL | where workflow == "{wf}"), (print repo = dynamic({json.dumps(expected)}) '
                     f'| mv-expand repo) | extend max_hours = iff(repo in~ (dynamic({json.dumps(list(daily))})), 30, 10)')
            if suffix == "estate-jobs-missed":
                if not estate_repo:
                    continue
                q = f'union (HarnessResults_CL | where tolower(repo) == "{estate_repo}" and workflow in (dynamic(["estate-github"])))'
            out.append({"name": f"alert-{STEM}-{suffix}", "enabled": suffix != disabled, "criteria": {"allOf": [{"query": q}]}})
    return out


def deps(*names, params=None):
    params = params or {}
    return [{"name": n, "properties": {"provisioningState": "Succeeded",
                                       "parameters": {k: {"type": "x", "value": v} for k, v in params.get(n, {}).items()},
                                       "outputs": {}}} for n in names]


GITHUB_PARAMS = {"activityRulesEnabled": True, "securityRulesEnabled": True, "missedRunRulesEnabled": True, "estateRepo": ""}
ALL_DEPS = deps("harness-core", "harness-notify", "harness-github-alerts", "harness-github-dashboards",
                params={"harness-github-alerts": GITHUB_PARAMS, "harness-notify": {"enableEscalation": False}})


def res(name, type_, part, managed="harness-setup"):
    tags = {"workload": "security-harness", "harness-install": STEM, "managed-by": managed}
    if part:
        tags["harness-part"] = part
    return {"name": name, "type": type_, "tags": tags}


DASH = "Microsoft.Dashboard/dashboards"
RESOURCES = [res("ag-harness-test-page", "Microsoft.Insights/actionGroups", "core"),
             res(f"alert-{STEM}-w6-exploited-vulnerability", "Microsoft.Insights/scheduledQueryRules", "github"),
             res(f"alert-{STEM}-n5-role-assigned", "Microsoft.Insights/scheduledQueryRules", "estate", "team")] + \
            [res(f"security-harness-{k}", DASH, "github") for k in ("action-needed", "health", "prs-actions")]

GROUPS = [{"name": "ag-harness-notify", "enabled": True, "emailReceivers": [{"name": "e"}]},
          {"name": "ag-harness-page", "enabled": True, "emailReceivers": [{"name": "e"}], "smsReceivers": [{"name": "s"}]}]
W4C = [{"name": f"alert-{STEM}-w4c-activity-export-changed", "enabled": True,
        "condition": {"allOf": [{"field": "resourceId", "equals": "/subscriptions/s/providers/microsoft.insights/diagnosticSettings/harness-test-activity"}]}}]


def run_azure(tmp_path, *, a1, a2=None, rules=None, groups=GROUPS, args=("--read-only",), deployments=None,
              resources=None, actlog=None, est08=None):
    canned = tmp_path / "canned"
    canned.mkdir(parents=True, exist_ok=True)
    (canned / "a1.json").write_text(json.dumps(a1))
    (canned / "a2.json").write_text(json.dumps(a2 or []))
    (canned / "est08.json").write_text(json.dumps(est08 or []))
    (canned / "rules.json").write_text(json.dumps(rules if rules is not None else rules_json(["o/app", "o/other"])))
    (canned / "groups.json").write_text(json.dumps(groups))
    (canned / "deployments.json").write_text(json.dumps(ALL_DEPS if deployments is None else deployments))
    (canned / "resources.json").write_text(json.dumps(RESOURCES if resources is None else resources))
    (canned / "actlog.json").write_text(json.dumps(W4C if actlog is None else actlog))
    b = tmp_path / "bin"
    b.mkdir(exist_ok=True)
    (b / "az").write_text(AZ_STUB)
    (b / "az").chmod(0o755)
    env = {**os.environ, "PATH": f"{b}:{os.environ['PATH']}", "AZ_CANNED": str(canned), "LOG": str(tmp_path / "live.log"),
           "TMPDIR": str(tmp_path)}
    return subprocess.run(["bash", str(LIVE / "azure.sh"), "--subscription", "s", "--resource-group", "rg",
                           "--workspace", "law-harness-test", *args], capture_output=True, text=True, env=env,
                          start_new_session=True, timeout=300)


FRESH = [{"repo": "o/app", "workflow": "repo-nightly", "age_h": 3.0}, {"repo": "o/app", "workflow": "repo-watch", "age_h": 1.0}]
MARKERS = [{"repo": "o/app", "source": s, "outcome": "PASS"} for s in ("prs", "runs")] + \
          [{"repo": "o/other", "source": s, "outcome": "PASS"} for s in ("prs", "runs")]


def test_azure_one_silent_repo_fails(tmp_path):
    """Two expected repos, one silent: A1 FAIL for the silent one (3.3.0 passed on any repo's rows)."""
    r = run_azure(tmp_path, a1=FRESH, a2=MARKERS)
    assert "PASS  A1 o/app repo-nightly" in r.stdout
    assert "FAIL  A1 o/other repo-nightly: no check rows in 2 days" in r.stdout
    assert "FAIL  A1 o/other repo-watch: no check rows in 2 days" in r.stdout
    assert r.returncode == 1


def test_azure_watch_limit_10h_and_daily_30h(tmp_path):
    a1 = FRESH + [{"repo": "O/Other", "workflow": "repo-nightly", "age_h": 2.0},
                  {"repo": "o/other", "workflow": "repo-watch", "age_h": 12.0}]
    r = run_azure(tmp_path, a1=a1, a2=MARKERS)
    assert "FAIL  A1 o/other repo-watch: newest row 12.0 h old (limit 10 h)" in r.stdout
    r = run_azure(tmp_path, a1=a1, a2=MARKERS, rules=rules_json(["o/app", "o/other"], daily=["O/other"]))
    assert "PASS  A1 o/other repo-watch: newest row 12.0 h old (limit 30 h)" in r.stdout


def test_azure_old_workflow_keys_are_not_rows_of_the_new_jobs(tmp_path):
    """3.4.0 (S6): rows with the old keys (nightly-estate, advisory-watch) no longer count."""
    old = [{"repo": "o/app", "workflow": "nightly-estate", "age_h": 1.0}, {"repo": "o/app", "workflow": "advisory-watch", "age_h": 1.0}]
    r = run_azure(tmp_path, a1=old, a2=MARKERS, rules=rules_json(["o/app"]))
    assert "FAIL  A1 o/app repo-nightly: no check rows in 2 days" in r.stdout
    calls = (tmp_path / "canned" / "calls.txt").read_text()
    assert "workflow in ('repo-nightly', 'repo-watch', 'estate-github', 'estate-azure', 'estate-watch')" in calls
    assert "nightly-estate" not in (LIVE / "azure.sh").read_text() and "nightly-estate" not in (LIVE / "azure_checks.py").read_text()


def test_azure_estate_jobs_of_the_estate_repo(tmp_path):
    """ESTATE_REPO from the deployed estate-jobs-missed rule: estate-github and estate-azure 26 h, estate-watch 10 h."""
    a1 = FRESH + [{"repo": "o/harness", "workflow": "estate-github", "age_h": 20.0},
                  {"repo": "o/harness", "workflow": "estate-azure", "age_h": 27.0},
                  {"repo": "o/harness", "workflow": "estate-watch", "age_h": 11.0}]
    r = run_azure(tmp_path, a1=a1, a2=MARKERS, rules=rules_json(["o/app"], estate_repo="o/harness"))
    assert "PASS  A1 o/harness estate-github: newest row 20.0 h old (limit 26 h)" in r.stdout
    assert "FAIL  A1 o/harness estate-azure: newest row 27.0 h old (limit 26 h)" in r.stdout
    assert "FAIL  A1 o/harness estate-watch: newest row 11.0 h old (limit 10 h)" in r.stdout
    r = run_azure(tmp_path / "flag", a1=FRESH, a2=MARKERS, rules=rules_json(["o/app"]), args=("--read-only", "--estate-repo", "O/Harness"))
    assert "FAIL  A1 o/harness estate-watch: no check rows in 2 days (limit 10 h)" in r.stdout
    r = run_azure(tmp_path / "none", a1=FRESH, a2=MARKERS, rules=rules_json(["o/app"]))
    assert "A1 estate jobs not checked: no ESTATE_REPO" in r.stderr


def test_azure_collector_marker_error_fails(tmp_path):
    a2 = [{"repo": "o/app", "source": "prs", "outcome": "ERROR", "reason": "HTTP 403"}]
    r = run_azure(tmp_path, a1=FRESH, a2=a2, rules=rules_json(["o/app"]))
    assert "FAIL  A2 o/app collector prs: newest marker ERROR (HTTP 403)" in r.stdout


def test_azure_every_rule_and_receivers(tmp_path):
    r = run_azure(tmp_path, a1=FRESH, a2=MARKERS, rules=rules_json(["o/app"], disabled="w6-exploited-vulnerability"))
    assert "FAIL  A3 github: alert-harness-test-w6-exploited-vulnerability deployed but disabled" in r.stdout
    assert "PASS  A3 github: alert-harness-test-finding-opened enabled" in r.stdout
    assert "PASS  A3 github: alert-harness-test-item-overdue enabled" in r.stdout
    r = run_azure(tmp_path / "g", a1=FRESH, a2=MARKERS, rules=rules_json(["o/app"]),
                  groups=[{"name": "ag-harness-notify", "enabled": True, "emailReceivers": []}])
    assert "FAIL  A3 core: action group ag-harness-notify has no receivers" in r.stdout


def test_azure_rules_follow_the_deployment_parameters(tmp_path):
    """W-4 only with activityRulesEnabled, estate-jobs-missed only with estateRepo (no false FAIL)."""
    p = {**GITHUB_PARAMS, "activityRulesEnabled": False}
    d = deps("harness-core", "harness-notify", "harness-github-alerts", "harness-github-dashboards",
             params={"harness-github-alerts": p})
    r = run_azure(tmp_path, a1=FRESH, a2=MARKERS, deployments=d, rules=rules_json(["o/app"], drop=("w4-monitoring-changed",)))
    assert "PASS  A3 github: w4-monitoring-changed not deployed, as set (activityRulesEnabled = False" in r.stdout
    assert "PASS  A3 github: estate-jobs-missed not deployed, as set (estateRepo = ''" in r.stdout
    r = run_azure(tmp_path / "stale", a1=FRESH, a2=MARKERS, deployments=d, rules=rules_json(["o/app"]))
    assert "FAIL  A3 github: alert-harness-test-w4-monitoring-changed deployed although activityRulesEnabled = False" in r.stdout


def test_azure_estate_part_present_or_absent(tmp_path):
    """The Azure and Entra part is the team's: absent is a note, FAIL only with --expect-estate. W-4c is an
    Activity Log alert that names the export it watches."""
    r = run_azure(tmp_path, a1=FRESH, a2=MARKERS, rules=rules_json(["o/app"], parts=("core", "github")), actlog=[])
    assert "FAIL  A3 estate" not in r.stdout
    assert "A3 estate: rule n5-role-assigned not deployed (the Azure and Entra part is the team's" in r.stderr
    r = run_azure(tmp_path / "x", a1=FRESH, a2=MARKERS, rules=rules_json(["o/app"], parts=("core", "github")), actlog=[],
                  args=("--read-only", "--expect-estate"))
    assert "FAIL  A3 estate: rule n5-role-assigned not deployed (--expect-estate)" in r.stdout
    assert "FAIL  A3 estate: W-4c Activity Log alert (activity export changed) not deployed (--expect-estate)" in r.stdout
    r = run_azure(tmp_path / "w4c", a1=FRESH, a2=MARKERS, rules=rules_json(["o/app"]))
    assert "PASS  A3 estate: alert-harness-test-w4c-activity-export-changed (W-4c) enabled, watches export harness-test-activity" in r.stdout
    assert "A3 estate: w4b-entra-audit-log-silent" not in r.stderr          # deployed (on request): checked, not noted
    assert "PASS  A3 estate: alert-harness-test-w4b-entra-audit-log-silent enabled" in r.stdout


def test_azure_parts_tags_and_the_four_dashboards(tmp_path):
    r = run_azure(tmp_path, a1=FRESH, a2=MARKERS)
    assert "PASS  A8 every harness resource carries a harness-part tag (core 1, github 4, estate 1)" in r.stdout
    assert "PASS  A8 no estate resource is marked managed-by=harness-setup" in r.stdout
    for k in ("action-needed", "health", "prs-actions"):
        assert f"PASS  A8 dashboard security-harness-{k} (github)" in r.stdout
    assert "FAIL  A8 dashboard *-azure-entra missing (step estate-dashboard)" in r.stdout   # the estate part is installed
    r = run_azure(tmp_path / "noestate", a1=FRESH, a2=MARKERS, resources=[x for x in RESOURCES if x["tags"]["harness-part"] != "estate"])
    assert "A8 dashboard *-azure-entra not deployed (the Azure and Entra part is not installed)" in r.stderr
    for n in ("harness-core", "harness-notify", "harness-github-alerts", "harness-github-dashboards"):
        assert f"PASS  A8 deployment {n} Succeeded" in r.stdout
    bad = RESOURCES + [res("dcr-harness-test-results", "Microsoft.Insights/dataCollectionRules", None),
                       res(f"alert-{STEM}-w1-privileged-role-added", "Microsoft.Insights/scheduledQueryRules", "estate"),
                       res("security-harness-action", DASH, None)]
    r = run_azure(tmp_path / "bad", a1=FRESH, a2=MARKERS, resources=bad, args=("--read-only", "--expect-estate"))
    assert ("FAIL  A8 2 harness resources carry no harness-part tag (core, github or estate): dcr-harness-test-results, "
            "security-harness-action. An install from before 3.4.0: install 3.4.0 fresh and delete these by hand") in r.stdout
    assert f"FAIL  A8 estate resources marked managed-by=harness-setup (they are the team's, managed-by=team): alert-{STEM}-w1-privileged-role-added" in r.stdout
    assert "FAIL  A8 dashboard security-harness-action has a name from before 3.4.0 (D1)" in r.stdout
    assert "FAIL  A8 dashboard *-azure-entra missing (step estate-dashboard)" in r.stdout
    assert "FAIL  A8 deployment harness-estate-alerts missing (run setup.sh estate-alerts)" in r.stdout


def test_azure_est08_outcomes(tmp_path):
    rules = rules_json(["o/app"], estate_repo="o/harness")
    r = run_azure(tmp_path, a1=FRESH, a2=MARKERS, rules=rules,
                  est08=[{"repo": "o/harness", "outcome": "NOT_CONFIGURED", "reason": "entra_settings_unreadable"}])
    assert "FAIL  EST-08" not in r.stdout and "Reader at /providers/Microsoft.aadiam" in r.stderr
    r = run_azure(tmp_path / "f", a1=FRESH, a2=MARKERS, rules=rules,
                  est08=[{"repo": "o/harness", "outcome": "FAIL", "reason": "export_missing"}])
    assert "FAIL  EST-08 o/harness: FAIL (export_missing)" in r.stdout
    r = run_azure(tmp_path / "n", a1=FRESH, a2=MARKERS, rules=rules)
    assert "FAIL  EST-08 no row in 2 days from o/harness" in r.stdout
    r = run_azure(tmp_path / "p", a1=FRESH, a2=MARKERS, rules=rules, est08=[{"repo": "o/harness", "outcome": "PASS"}])
    assert "PASS  EST-08 o/harness: log exports in place (PASS)" in r.stdout


def test_azure_read_only_calls_only_show_list_and_query(tmp_path):
    """--read-only is strictly read-only: every az call it makes is a show, list or query (3.4.0, G6)."""
    run_azure(tmp_path, a1=FRESH, a2=MARKERS, deployments=ALL_DEPS + deps("harness-github-alerts-drift", "harness-estate-vpn",
                                                                          "harness-estate-dashboard"))
    calls = [c for c in (tmp_path / "canned" / "calls.txt").read_text().splitlines() if c]
    assert len(calls) > 20
    write_verbs = {"create", "delete", "update", "set", "add", "remove", "tag", "assign", "put", "invoke", "rest", "purge",
                   "start", "stop", "enable", "disable", "import", "upgrade", "login", "logout"}
    for c in calls:
        words = [w for w in c.split() if not w.startswith("-")][:5]
        assert not (write_verbs & set(words)), c
        assert any(v in words for v in ("show", "list", "query")), c
    assert any(c.startswith("graph query") for c in calls)                     # A5 ran the Resource Graph panels
    # With a drill config, --read-only still never runs setup.sh (not even its plan) and writes nothing.
    cfg = tmp_path / "drill.env"
    cfg.write_text(f"RESOURCE_GROUP={DRILL_RG}\nGITHUB_REPO=o/throwaway\n")
    before = cfg.read_text()
    r = run_azure(tmp_path / "drill", a1=FRESH, a2=MARKERS, args=("--read-only", "--drill-config", str(cfg)))
    assert "WOULD RUN (plan, read-only)" in r.stderr and cfg.read_text() == before
    for c in [c for c in (tmp_path / "drill" / "canned" / "calls.txt").read_text().splitlines() if c]:
        words = [w for w in c.split() if not w.startswith("-")][:5]
        assert not (write_verbs & set(words)) and any(v in words for v in ("show", "list", "query")), c
    assert any("deployment group show" in c and "harness-github-alerts-drift" in c for c in calls)


def test_azure_skips_the_azure_and_entra_dashboard_when_not_deployed(tmp_path):
    r = run_azure(tmp_path, a1=FRESH, a2=MARKERS)
    assert "Azure and Entra dashboard not deployed (no harness-estate-dashboard): its panels are not run" in r.stderr
    r = run_azure(tmp_path / "e", a1=FRESH, a2=MARKERS, args=("--read-only", "--expect-estate"))
    assert "FAIL  A5 Azure and Entra dashboard not deployed (--expect-estate)" in r.stdout


def test_azure_repo_filter_ignores_case(tmp_path):
    r = run_azure(tmp_path, a1=FRESH, a2=MARKERS, args=("--read-only", "--repo", "O/App"))
    assert "PASS  A1 o/app repo-nightly" in r.stdout and "o/other" not in r.stdout.split("A1 ")[1]
    calls = (tmp_path / "canned" / "calls.txt").read_text()
    assert "repo =~ 'O/App'" in calls


def test_azure_help_says_workspace_name(tmp_path):
    r = subprocess.run(["bash", str(LIVE / "azure.sh"), "--help"], capture_output=True, text=True)
    assert "--workspace NAME" in r.stdout and "not its workspace id" in r.stdout and "--expect-estate" in r.stdout
    r = subprocess.run(["bash", str(LIVE / "azure.sh"), "--subscription", "s", "--resource-group", "rg",
                        "--workspace", "0f3c2a1b-1111-2222-3333-444455556666"], capture_output=True, text=True)
    assert r.returncode == 2 and "takes the workspace name, not its id" in r.stderr


def test_azure_drills_use_the_340_commands(tmp_path):
    """A6 and A9 (dry run): plan all, all, the split drill (plan upgrade, upgrade --overwrite-drift, teardown
    github, teardown all); no removed flag; every setup write says it pages W-4 or deletes."""
    cfg = tmp_path / "drill.env"
    cfg.write_text(f"RESOURCE_GROUP={DRILL_RG}\nGITHUB_REPO=o/throwaway\n")
    r = run_azure(tmp_path, a1=FRESH, a2=MARKERS, args=("--dry-run", "--drill-config", str(cfg)))
    out = r.stderr
    for want in ("setup.sh plan all --config", "setup.sh all --config", "setup.sh estate-logs --config",
                 "setup.sh plan upgrade --config", "setup.sh upgrade --config", "--overwrite-drift",
                 "setup.sh teardown github --config", "setup.sh teardown all --config", f"--confirm-group {DRILL_RG}",
                 "alert-harness-drill-finding-opened", "alert-harness-drill-n5-role-assigned"):
        assert want in out, want
    t = (LIVE / "azure.sh").read_text()
    assert "--teardown" not in t.replace("teardown github", "").replace("teardown all", "") or "--teardown " not in t
    assert ' --dry-run"' not in t and "setup.sh\" --config \"$DRILL\" --dry-run" not in t
    for why in re.findall(r'rw "([^"]*)"', t):
        assert "W-4" in why or "teardown" in why or "delete" in why, why
    r = run_azure(tmp_path / "same", a1=FRESH, a2=MARKERS, args=("--dry-run", "--drill-config", str(cfg)) )
    cfg2 = tmp_path / "same.env"
    cfg2.write_text("RESOURCE_GROUP=rg\n")
    r = run_azure(tmp_path / "rg", a1=FRESH, a2=MARKERS, args=("--dry-run", "--drill-config", str(cfg2)))
    assert r.returncode == 2 and "must name its own resource group" in r.stderr


# ------------------------------------------------------------------------------ panel_queries.py: Resource Graph

def test_panel_queries_runs_resource_graph_panels_and_skips_a_dashboard(tmp_path):
    dash = tmp_path / "dash"
    dash.mkdir()
    la = {"title": "LA", "targets": [{"queryType": "Azure Log Analytics", "azureLogAnalytics": {"query": "T | where $__timeFilter(TimeGenerated)"}}]}
    arg = {"title": "ARG", "targets": [{"queryType": "Azure Resource Graph", "azureResourceGraph": {"query": "resources | where subscriptionId == '$sub'"}}],
           "fieldConfig": {"overrides": [{"matcher": {"id": "byName", "options": "Rule"},
                                          "properties": [{"id": "links", "value": [{"url": "${__data.fields.link_rule}"}]}]}]}}
    (dash / "one.json").write_text(json.dumps({"panels": [la, arg]}))
    (dash / "azure-entra.json").write_text(json.dumps({"panels": [la]}))
    b = tmp_path / "bin"
    b.mkdir()
    (b / "az").write_text(r"""#!/usr/bin/env python3
import json, os, sys
a = sys.argv[1:]
open(os.environ["CALLS"], "a").write(json.dumps(a) + "\n")
if a[:2] == ["extension", "show"]: sys.exit(int(os.environ.get("NO_EXT", "0")))
if a[:2] == ["graph", "query"]: print(json.dumps({"data": [{"Rule": "r", "link_rule": "u"}], "count": 1}))
else: print("[]")
""")
    (b / "az").chmod(0o755)
    calls = tmp_path / "calls.jsonl"
    env = {**os.environ, "PATH": f"{b}:{os.environ['PATH']}", "CALLS": str(calls)}
    cmd = [sys.executable, str(LIVE / "panel_queries.py"), "--workspace-id", "w", "--subscription", "SUB1",
           "--dashboards", str(dash), "--skip", "azure-entra"]
    r = subprocess.run(cmd, capture_output=True, text=True, env=env)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "one\tARG\tDATA\t1" in r.stdout and "one\tLA\tEMPTY\t0" in r.stdout and "azure-entra" not in r.stdout
    got = [json.loads(x) for x in calls.read_text().splitlines()]
    g = next(c for c in got if c[:2] == ["graph", "query"])
    assert g[g.index("--subscriptions") + 1] == "SUB1" and "subscriptionId == 'SUB1'" in g[g.index("-q") + 1]
    r = subprocess.run(cmd, capture_output=True, text=True, env={**env, "NO_EXT": "1"})
    assert r.returncode == 1 and "az extension add -n resource-graph" in r.stdout
    assert not any(c[:2] == ["extension", "add"] for c in (json.loads(x) for x in calls.read_text().splitlines()))


def test_panel_queries_puts_the_workspace_resource_id_into_the_queries():
    """Harness health's change panels read the resource group from $workspace: on a live run the
    workspace resource id is put in, so they return the group's rows instead of nothing."""
    import importlib.util  # noqa: PLC0415 (kept out of the header: line numbers of the file stay)
    spec = importlib.util.spec_from_file_location("panel_queries", LIVE / "panel_queries.py")
    pq = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(pq)
    wid = "/subscriptions/S/resourceGroups/rg/providers/Microsoft.OperationalInsights/workspaces/law"
    q = 'print rg = extract(@"(?i)/resourceGroups/([^/]+)", 1, "$workspace") | where x == "${workspace}"'
    assert pq.plain(q, 7, "S", wid) == q.replace("${workspace}", wid).replace("$workspace", wid)
    assert pq.plain(q, 7, "S") == q                       # no id given: unchanged
    health = (HARNESS / "azure" / "dashboards" / "health.json")
    used = [q for d in [health] for _, kind, q in pq.queries(d) if kind == "logs" and "$workspace" in q]
    assert used and all("$workspace" not in pq.plain(q, 7, "S", wid) for q in used)
    azure_sh = (LIVE / "azure.sh").read_text()
    assert '--workspace-resource-id "$WSRID"' in azure_sh


def test_azure_reports_drift_against_the_drift_record(tmp_path):
    """D9: the github rules as listed now against the baseline of deployment record harness-github-alerts-drift."""
    sys.path.insert(0, str(HARNESS / "azure" / "lib"))
    import drift as D  # noqa: PLC0415
    rules = rules_json(["o/app"])
    names = [r["name"] for r in rules if any(r["name"].endswith("-" + s) for s in RULES["github"])]
    base = {"step": "github-alerts", "taken": "2026-12-21T00:00:00Z", "resources": D.canon("rule", rules, names)}
    (tmp_path / "canned").mkdir()
    (tmp_path / "canned" / "drift.json").write_text(json.dumps(base))
    d = ALL_DEPS + deps("harness-github-alerts-drift")
    r = run_azure(tmp_path, a1=FRESH, a2=MARKERS, rules=rules, deployments=d)
    assert f"PASS  A3 github: no drift on the {len(names)} harness rules" in r.stdout
    edited = [dict(x, enabled=False) if x["name"].endswith("-finding-opened") else x for x in rules]
    r = run_azure(tmp_path, a1=FRESH, a2=MARKERS, rules=edited, deployments=d)
    assert f"FAIL  A3 github: drift: alert-{STEM}-finding-opened: enabled: true -> false" in r.stdout
    assert "A8" in r.stdout and "harness-github-alerts-drift" not in r.stdout.split("A8", 1)[1].split("A1")[0]
