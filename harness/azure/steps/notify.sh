# shellcheck shell=bash
# Step notify (3.4.0). Defines step_notify_plan, step_notify_apply, step_notify_check (and optionally
# step_notify_ask, step_notify_installed); contract in steps/_registry.sh. Empty until its group builds it:
# setup.sh notify then falls back to the 3.3.1 code in lib/legacy.sh where one exists.
