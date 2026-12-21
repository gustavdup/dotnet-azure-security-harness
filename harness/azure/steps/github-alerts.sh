# shellcheck shell=bash
# Step github-alerts (3.4.0). Defines step_github_alerts_plan, step_github_alerts_apply, step_github_alerts_check (and optionally
# step_github_alerts_ask, step_github_alerts_installed); contract in steps/_registry.sh. Empty until its group builds it:
# setup.sh github-alerts then falls back to the 3.3.1 code in lib/legacy.sh where one exists.
