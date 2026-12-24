"""The command line of self-improvement and of the new 4.0.0 checks (group F0).

    python -m harnesslib self-improve <command> ...    the pipeline steps (workflow self-improve.yml, W1)
    python -m harnesslib <check command> ...           coverage, flaky, botpr, js-audit, startup-smoke,
                                                       licences, agents-md (workflows pr-gate and repo-nightly, W2)

The names, the contract arguments and the exit codes are fixed here; each owner group writes the
function the table names. A module may add more (optional) arguments with
`add_args(command: str, parser)`. Nothing else in a wave-1 group edits this file.

Exit codes (all commands):
  0  done; or self-improvement is off (the only silent success: "self-improvement is off: <reason>")
  1  done, and the answer is no: a guard refused, a check failed, a decision says stop
  2  could not run (GitHub or the provider failed); never a pass
  3  configuration error (a settings file the loader refuses)
  4  not built yet (a stub raised NotImplementedError); never a pass

Every self-improve command except those in SWITCH_EXEMPT checks the switch first (config.switch_state
with the repo's settings) and exits 0 with the message when it is off. The commands in
FINDING_ISSUES_SWITCH (not AI) check their own switch, HARNESS_FINDING_ISSUES, instead.

Binding contract: scratchpad naming-400.md section 2.
"""
from __future__ import annotations

import argparse
import importlib
import os
import re
import sys
from pathlib import Path

EXIT_OK, EXIT_NO, EXIT_ERROR, EXIT_CONFIG, EXIT_NOT_BUILT = 0, 1, 2, 3, 4
PKG = "harnesslib.selfimprove"


def _a(*flags, **kw):
    return (flags, kw)


ISSUE = _a("--issue", type=int, required=True, help="the task issue number")
PR = _a("--pr", type=int, required=True, help="the pull request number")
OUT = _a("--out", required=True, help="output file")

# command -> (module, function, owner group, help, contract arguments)
SELF_IMPROVE: dict[str, tuple] = {
    "switch": (f"{PKG}.cli", "cmd_switch", "F0", "print enabled=on|off and the reason (GITHUB_OUTPUT lines)",
               [_a("--github-output", action="store_true", help="also append the lines to $GITHUB_OUTPUT"),
                _a("--live", action="store_true",
                   help="read the switch as it is now (HARNESS_SI_VARS_TOKEN), not as the run started; "
                        "the first step of every job that calls the AI or writes")]),
    "detect": (f"{PKG}.cli", "cmd_detect", "F0", "run the detectors and write the signals file",
               [OUT, _a("--only", default="", help="comma-separated detector kinds (default: all)"),
                _a("--results", default="", help="result files of the triggering run (workflow_run)"),
                _a("--event", default="", help="event payload file (default $GITHUB_EVENT_PATH)")]),
    "triage": (f"{PKG}.controller", "cmd_triage", "C1",
               "dedupe, ignores, cooldown and caps; open or update one issue per signal; write the tasks file",
               [_a("--signals", required=True), OUT]),
    "role": (f"{PKG}.roles", "cmd_role", "A1", "run one text role for a task (no GitHub write)",
             [_a("--role", required=True, choices=("create_issue", "review_issue", "plan", "review")),
              _a("--task", required=True, help="task file (from triage or decide)"), OUT,
              _a("--workdir", default="", help="read-only checkout (plan, review)")]),
    "publish": (f"{PKG}.issues", "cmd_publish", "C2", "write role outputs into the issue sections and the status comment",
                [_a("--task", required=True), _a("--role-output", action="append", default=[], help="ROLE=FILE")]),
    "replan": (f"{PKG}.replan", "cmd_replan", "C1",
               "a go-ahead or /replan on a stale plan: keep the old plan, reset it, write the tasks file (plan role only)",
               [ISSUE, OUT, _a("--event", default="", help="event payload file (default $GITHUB_EVENT_PATH)")]),
    "decide": (f"{PKG}.controller", "cmd_decide", "C1", "go-ahead, start policy and limits: start=yes|no, engine, wait_reason",
               [ISSUE, OUT]),
    "code": (f"{PKG}.engines.runner", "cmd_code", "A2", "engine runner, AI job: edit the checkout, write the patch",
             [ISSUE, _a("--workdir", required=True), _a("--out-patch", required=True),
              _a("--failure", default="", help="harness-written failure summary of the last attempt")]),
    "push": (f"{PKG}.engines.runner", "cmd_push", "A2", "engine runner, no-AI job: guard the patch, push, open or update the draft PR",
             [ISSUE, _a("--patch", required=True), _a("--workdir", required=True)]),
    "assign": (f"{PKG}.engines.cloud_agent", "cmd_assign", "A3", "engine cloud-agent: assign the issue (first attempt) or ask for a fix",
               [ISSUE, _a("--failure", default="")]),
    "approve-runs": (f"{PKG}.engines.cloud_agent", "cmd_approve_runs", "A3",
                     "engine cloud-agent: guard the pushed head, then approve its held workflow runs",
                     [PR, _a("--head-sha", required=True)]),
    "judge": (f"{PKG}.controller", "cmd_judge", "C1", "after a gate run on an agent PR: next=fix|review|rerun|confirm|done|stop",
              [_a("--run-id", required=True), OUT]),
    "apply-review": (f"{PKG}.controller", "cmd_apply_review", "C1", "apply the AI review: one more fix, or mark ready",
                     [ISSUE, _a("--review", required=True, help="the review role's output file"), OUT]),
    "outcome": (f"{PKG}.outcomes", "cmd_outcome", "L1", "a closed agent PR: record merged or rejected, ask for a reason label",
                [PR]),
    "rollback": (f"{PKG}.outcomes", "cmd_rollback", "L1", "si-rollback on a merged agent PR: open the revert PR", [PR]),
    "lessons": (f"{PKG}.outcomes", "cmd_lessons", "L1", "the monthly lessons issue",
                [_a("--month", required=True, help="YYYY-MM")]),
    "ignore": (f"{PKG}.snooze", "cmd_ignore", "C2", "si:snooze or si:wontfix on a suggestion (Addendum A1)",
               [ISSUE, _a("--event", default="", help="event payload file (default $GITHUB_EVENT_PATH)")]),
    "backlog-report": (f"{PKG}.backlog_report", "cmd_backlog_report", "C2", "the weekly exception and backlog report issue",
                       [_a("--out", default="", help="also write the report here")]),
    "finding-issues": (f"{PKG}.issues", "cmd_finding_issues", "C2", "one issue per nightly finding (row 16)",
                       [_a("--verdict", required=True)]),
    "secret-alerts": (f"{PKG}.detect_secrets", "cmd_collect", "D2",
                      "missed-secret input: read the secret scanning alerts (App token), write the facts and the commits to scan",
                      [OUT]),
    "secret-alerts-match": (f"{PKG}.detect_secrets", "cmd_match", "D2",
                            "missed-secret input: mark the alert locations the Gitleaks report covers", []),
    "status": (f"{PKG}.health", "cmd_status", "C1", "switch, provider, roles, credentials (names), open tasks, last run",
               [_a("--json", action="store_true"), _a("--out", default="")]),
    "doctor": (f"{PKG}.health", "cmd_doctor", "C1", "everything status shows, plus what is missing or not honoured",
               [_a("--live", action="store_true", help="one tiny call per role to prove model and effort")]),
    "health": (f"{PKG}.health", "cmd_health", "C1", "HX-SELFIMPROVE: caps, misuse, stale instructions, credentials", []),
}
# Commands that run whatever the switch says (they only read, or report the switch itself).
SWITCH_EXEMPT = frozenset({"switch", "status", "doctor", "health"})
# Not AI (rows 16 and 20): their own switch, HARNESS_FINDING_ISSUES, instead of the master switch.
FINDING_ISSUES_SWITCH = frozenset({"finding-issues", "backlog-report"})

# Top-level check commands: command -> (module, function, owner group, help, contract arguments)
CHECKS: dict[str, tuple] = {
    "coverage": ("harnesslib.coverage", "main", "D1", "HX-COVERAGE: what the repo holds against what is covered",
                 [_a("--out", default="", help="also write the gaps as JSON")]),
    "flaky": (f"{PKG}.flaky", "main", "D2", "HX-FLAKY: flaky tests and expired quarantine",
              [_a("--trx-glob", action="append", default=[]), _a("--history", default="")]),
    "botpr": ("harnesslib.botpr", "main", "G1", "HX-BOTPR: an agent pull request cannot weaken a gate",
              [_a("--base-ref", required=True)]),
    "js-audit": ("harnesslib.jsaudit", "main", "N1", "PR-01-JS: npm and yarn package audit",
                 [_a("--check", default="PR-01-JS", choices=("PR-01-JS",))]),
    "startup-smoke": ("harnesslib.startup", "main", "N2", "PR-10 and EST-10: the app starts",
                      [_a("--check", required=True, choices=("PR-10", "EST-10")),
                       _a("--select", action="store_true", help="decide only: print run=true|false; a no writes NOT_RUN not_selected"),
                       _a("--run", action="store_true", help="start the hosts and write the result")]),
    "licences": ("harnesslib.licences", "main", "N3", "PR-11: licences from the build's SBOM",
                 [_a("--check", default="PR-11", choices=("PR-11",)), _a("--sbom-out", default="")]),
    "container-scan": ("harnesslib.containerscan", "main", "SI-off C2", "PR-07-DOCKER: Dockerfiles (Checkov) and compose files",
                       [_a("--list", default="", help="write the Dockerfiles to scan here, one a line, and stop"),
                        _a("--report", default="", help="Checkov's dockerfile report (JSON)")]),
    "agents-md": ("harnesslib.agentsmd", "main", "I1", "write or check the generated block in AGENTS.md",
                  [_a("--write", action="store_true"), _a("--check", action="store_true")]),
}


def _lazy(module: str, func: str, command: str, switch_checked: bool):
    def run(a) -> int:
        from ..policy import PolicyError
        if switch_checked:
            rc = _switch_gate(command)
            if rc is not None:
                return rc
        try:
            mod = importlib.import_module(module)
            return int(getattr(mod, func)(a) or 0)
        except NotImplementedError as exc:
            print(f"{command}: not built yet ({exc}); this is never a pass", file=sys.stderr)
            return EXIT_NOT_BUILT
        except PolicyError as exc:
            print(f"harness configuration error: {exc}", file=sys.stderr)
            return EXIT_CONFIG
        except Exception as exc:  # noqa: BLE001 - a crash is "could not run" (2), never 1 ("the answer is no": SI-14)
            print(f"{command}: could not run: {type(exc).__name__}: {str(exc)[:300]}", file=sys.stderr)
            return EXIT_ERROR
    return run


def _settings():
    from . import config
    return config.load(config.repo_settings_file(), allow_fake=bool(os.environ.get("HARNESS_SI_FAKEGH")))


def _switch_gate(command: str) -> int | None:
    """None to go on; else the exit code (0 when off)."""
    from . import config, names
    from ..policy import PolicyError
    if command in FINDING_ISSUES_SWITCH:
        s = config.finding_issues_state(os.environ)
        if not s.on:
            print(f"finding issues and the backlog report are off: {s.reason} "
                  f"({names.VAR_FINDING_ISSUES} is not on; {command} did nothing)")
            return EXIT_OK
        return None
    try:
        s = config.switch_state(os.environ, _settings())
    except PolicyError as exc:
        print(f"harness configuration error: {exc}", file=sys.stderr)
        return EXIT_CONFIG
    if not s.on:
        print(f"self-improvement is off: {s.reason} ({command} did nothing)")
        return EXIT_OK
    return None


def _add(sub, name: str, entry: tuple, switch_checked: bool) -> None:
    module, func, group, help_, args = entry
    p = sub.add_parser(name, help=f"{help_} [{group}]")
    for flags, kw in args:
        p.add_argument(*flags, **kw)
    try:
        mod = importlib.import_module(module)
    except Exception:  # noqa: BLE001 - one broken module never breaks the other commands; running it fails
        mod = None
    if mod is not None and hasattr(mod, "add_args"):
        mod.add_args(name, p)
    p.set_defaults(fn=_lazy(module, func, name, switch_checked))


def register_self_improve(sub) -> None:
    """`self-improve` and its commands, under harnesslib's top-level subparsers."""
    p = sub.add_parser("self-improve", help="4.0.0 self-improvement steps (off unless HARNESS_SELF_IMPROVE=on)")
    inner = p.add_subparsers(dest="si_cmd", required=True)
    for name, entry in SELF_IMPROVE.items():
        _add(inner, name, entry, switch_checked=name not in SWITCH_EXEMPT)


def register_checks(sub) -> None:
    for name, entry in CHECKS.items():
        _add(sub, name, entry, switch_checked=False)


# ------------------------------------------------------------------ the two commands F0 implements


def cmd_switch(a) -> int:
    from . import config
    if getattr(a, "live", False):
        return _switch_live(a)
    settings = _settings()
    s = config.switch_state(os.environ, settings)
    # The missed-secret detector's own switch (SEC7-6): off skips the si-secret-alerts job, so no App
    # token is minted and no alert is read for a detector that is off.
    ms = (getattr(settings, "missed_secrets", None) or {}).get("enabled", True) is not False
    lines = [f"enabled={'on' if s.on else 'off'}", f"reason={s.reason}", f"missed_secrets={'on' if ms else 'off'}"]
    if s.on:
        # 4.0.0-beta.5 (PR F): the runner of the AI jobs and the hosts their agent container may reach.
        # A bad HARNESS_AGENT_RUNNER, a refused provider (copilot) or a GitHub host in the list stops the run.
        from . import egress
        try:
            runner = egress.agent_runner(os.environ.get(egress.RUNNER_ENV, ""), os.environ.get("GITHUB_EVENT_NAME", ""))
            used = egress.ai_providers(settings)
            hosts = egress.allowlist(egress.load(), used["text"] + used["code"], os.environ.get(egress.FOUNDRY_ENV, ""),
                                     getattr(settings, "egress_mirrors", ()))
        except egress.EgressError as exc:
            print(f"::error title=self-improvement::{exc}", file=sys.stderr)
            return EXIT_CONFIG
        lines += [f"agent_runner={runner}", f"egress_hosts={' '.join(hosts)}"]
    print("\n".join(lines))
    if a.github_output and os.environ.get("GITHUB_OUTPUT"):
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
    return EXIT_OK


def _switch_live(a) -> int:
    """`switch --live` (SI-5): GitHub fixes the `vars` context when a workflow run starts, so a run that
    was on when it started stays on in every later job. The first step of each job that calls the AI
    or writes (si-roles, si-code, si-review, si-push) reads the variable now, through the reader token
    HARNESS_SI_VARS_TOKEN (Variables: read; that step only), and the job's later steps run only when
    it says on. Off: enabled=off, HARNESS_SELF_IMPROVE=off for the job's later steps, exit 0. A read
    that fails: exit 2 (red, nothing written). No reader token inside GitHub Actions: the value the run
    started with (source=run-start), with a notice saying how to stop this run now."""
    from . import config, gh as ghmod, names
    from ..policy import PolicyError
    env = os.environ
    repo = str(env.get("GITHUB_REPOSITORY", "")).strip()
    in_actions = str(env.get("GITHUB_ACTIONS", "")).strip().lower() == "true"
    token = str(env.get(ghmod.VARS_TOKEN_ENV, "")).strip()
    try:
        settings = _settings()
    except PolicyError as exc:
        print(f"harness configuration error: {exc}", file=sys.stderr)
        return EXIT_CONFIG
    if in_actions and not token:
        s = config.switch_state(env, settings)
        on, reason, source = s.on, s.reason, "run-start"
    else:
        try:
            reader = None if token else ghmod.client(read_only=True)
            config.require_live(reader, repo, env, settings)
            on, reason = True, "on"
        except config.SwitchedOff as exc:
            on, reason = False, str(exc) or "variable_not_on"
        except ghmod.GitHubError as exc:
            print(f"::error title=self-improvement::{names.VAR_SWITCH} could not be read now "
                  f"({str(exc)[:200]}): this job stops and writes nothing", file=sys.stderr)
            return EXIT_ERROR
        source = "live"
    lines = [f"enabled={'on' if on else 'off'}", f"reason={reason}", f"source={source}"]
    print("\n".join(lines))
    if not on:
        print(f"self-improvement is off ({reason}, read {'now' if source == 'live' else 'as this run started'}): "
              "this job stops here, before any AI call or write")
    elif source == "run-start":
        run = str(env.get("GITHUB_RUN_ID", "")).strip()
        print(f"::notice title=self-improvement::{names.VAR_SWITCH} is the value this run started with (GitHub "
              f"fixes vars when a run starts; {ghmod.VARS_TOKEN_ENV} is not set, so it cannot be read now). "
              f"Switching it off acts from the next run; to stop this run now: gh run cancel {run or 'RUN_ID'}"
              + (f" --repo {repo}" if repo else ""))
    if a.github_output and env.get("GITHUB_OUTPUT"):
        with open(env["GITHUB_OUTPUT"], "a", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
    if not on and env.get("GITHUB_ENV"):
        # The job's later harness commands see off too (their own switch check reads this).
        with open(env["GITHUB_ENV"], "a", encoding="utf-8") as f:
            f.write(f"{names.VAR_SWITCH}=off\n")
    return EXIT_OK


def cmd_detect(a) -> int:
    import json

    from .. import paths
    from . import detect, gh
    event_path = a.event or os.environ.get("GITHUB_EVENT_PATH", "")
    event = json.loads(Path(event_path).read_text()) if event_path and Path(event_path).exists() else {}
    try:
        client = gh.client(read_only=True)
    except gh.GitHubError:
        client = None
    ctx = detect.DetectContext(
        repo=os.environ.get("GITHUB_REPOSITORY", ""), repo_root=paths.repo(), harness_home=paths.home(),
        settings=_settings(), is_harness_repo=paths.is_central(),
        harness_repo=paths.source() or (os.environ.get("GITHUB_REPOSITORY", "") if paths.is_central() else ""), gh=client,
        results_dir=Path(a.results) if a.results else None, event=event)
    result = detect.run(ctx, [k for k in a.only.split(",") if k] or None)
    detect.write(Path(a.out), result)
    lines = result.not_run + result.failed + result.no_input
    for line in lines:
        print(f"detector {line}", file=sys.stderr)
    head = (f"{len(result.signals)} signals, {len(result.not_run)} detectors not built, {len(result.failed)} failed, "
            f"{len(result.no_input)} not run for want of input")
    print(head)
    summary = os.environ.get("GITHUB_STEP_SUMMARY", "")
    if summary and lines:
        # The run's summary page: why a request was not taken, or a detector did not run (LIVE4-10).
        with open(summary, "a", encoding="utf-8") as fh:
            fh.write("### Self-improvement detect\n\n" + head + "\n\n"
                     + "".join(f"- {re.sub(r'[`<>]', '', x)[:300]}\n" for x in lines) + "\n")
    if result.failed:
        return EXIT_ERROR
    return EXIT_NOT_BUILT if result.not_run else EXIT_OK


def main(argv=None) -> int:
    """`python -m harnesslib.selfimprove.cli self-improve ...` (tests); harnesslib's __main__ is the real entry."""
    ap = argparse.ArgumentParser(prog="harnesslib")
    sub = ap.add_subparsers(dest="cmd", required=True)
    register_self_improve(sub)
    register_checks(sub)
    a = ap.parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
