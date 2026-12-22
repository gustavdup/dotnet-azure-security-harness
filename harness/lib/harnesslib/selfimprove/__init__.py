"""Self-improvement (4.0.0): the harness finds its own gaps and breakages, opens one detailed issue
per root cause, has an AI plan, write and review the fix, runs the full gate until green within
limits, and hands a ready pull request to people. It never merges, never approves and never changes
settings or rulesets. Off by default (config.py: HARNESS_SELF_IMPROVE and enabled).

Layout and owners (scratchpad naming-400.md section 1):
  F0  names, model, config, gh, detect, cli, providers/base, engines/base      (frozen contracts)
  D1  detect_coverage (and harnesslib.coverage)
  D2  detect_dependabot, detect_errors, detect_deprecations, flaky
  C1  controller, ghfacts, limits, dedupe, goahead, health, detect_manual
  C2  issues, routing, backlog_report, snooze
  A1  providers/ (copilot_cli, claude_code, claude_subscription, foundry, fake), roles, sanitize
  A2  engines/runner        A3  engines/cloud_agent, copilotapi
  L1  outcomes              R1  detect_drills
"""
