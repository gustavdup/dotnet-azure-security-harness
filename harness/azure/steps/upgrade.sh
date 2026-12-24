# shellcheck shell=bash
# Command upgrade (3.4.0, plan 2.6, decision D12): brings the harness-owned part to this release with no
# question (the answers come from setup.env through load_install). It always redeploys the GitHub part
# (github-alerts, github-dashboards); core and notify only when the step revision shipped in
# setup-questions.json is higher than the one their deployment records (output stepRevision); the
# Azure and Entra part (estate-*) is the team's and is never touched. It writes alert rules, so it pages
# the on-call owner through W-4 (once per resource type it writes): it says so before the plan. Contract: steps/_registry.sh.

upgrade_revision() {  # upgrade_revision STEP: the deployed stepRevision output, or empty when there is none
  local v
  v="$(az deployment group show $(S) -g "$RG" -n "$(kv SDEPLOY "$(fn "$1")")" --query properties.outputs.stepRevision.value -o tsv 2>/dev/null || true)"
  case "$v" in ''|*[!0-9]*) printf '' ;; *) printf '%s' "$v" ;; esac
}

cmd_upgrade() {
  [ -z "${1:-}" ] || die "upgrade takes no argument"
  load_install
  local s f part shipped deployed state this list="" pages=""
  step "Upgrade install $STEM in $RG to harness $HARNESS_VERSION (no questions: answers from $CONFIG)"
  printf ' %-18s %-7s %-40s %s\n' step part state "this run"
  for s in $STEPS_ALL; do
    f="$(fn "$s")"; part="$(kv SPART "$f")"
    case "$s" in
      core|notify)
        shipped="$(kv SREV "$f")"
        if ! step_installed "$s"; then state="not installed"; this="not installed: run harness/azure/setup.sh $s"
        else
          deployed="$(upgrade_revision "$s")"
          if [ -z "$deployed" ]; then state="installed, revision unknown"; this="DEPLOY (to revision $shipped)"; list="$list $s"
          elif [ "$deployed" -lt "$shipped" ]; then state="installed, revision $deployed"; this="DEPLOY (revision $deployed -> $shipped)"; list="$list $s"
          else state="installed, revision $deployed (current)"; this="skipped"; fi
        fi ;;
      github-alerts|github-dashboards)
        if step_installed "$s"; then state="installed"; else state="not installed"; fi
        this="DEPLOY"; list="$list $s" ;;
      estate-*) state="the team's (Azure and Entra)"; this="never touched by upgrade" ;;
      core-reader)   # round 3 R3-4: say so when the identity exists but ESTATE_REPO is empty
        state="$(status_reader_state "optional, run by name")"; this="never touched by upgrade (run harness/azure/setup.sh $s)" ;;
      *) state="optional, run by name"; this="never touched by upgrade (run harness/azure/setup.sh $s)" ;;
    esac
    printf ' %-18s %-7s %-40s %s\n' "$s" "$part" "$state" "$this"
  done
  for s in $list; do
    step_built "$s" || not_built "step $s (upgrade needs it)"
    if [ "$(kv SPAGES "$(fn "$s")")" = yes ]; then pages="$pages $s"; fi
  done
  if [ -n "$pages" ]; then
    say ""
    say "PAGES: this upgrade writes resources W-4 (monitoring changed) watches, so W-4 pages the on-call owner (once per resource type written)"
    say "   (at W-4's level in alert-routes.yml: $(paging_rule_level W-4)). Writes that page:$(for s in $pages; do printf ' %s (%s)' "$s" "$(upgrade_pages_what "$s")"; done)."
    say "   Tell the on-call person before you apply."
  fi
  [ "$REPLACE" = 0 ] || say "--replace: no effect on upgrade (the team's dashboard is never touched; use estate-dashboard --replace)."
  # shellcheck disable=SC2086
  ASK=0 run_steps $list
}

upgrade_pages_what() {  # upgrade_pages_what STEP: what that step writes that W-4 watches
  case "$1" in
    core) printf 'the data collection rule and the results table' ;;
    notify) printf 'action groups and Logic Apps' ;;
    github-alerts) printf 'the harness alert rules' ;;
    *) printf 'resources W-4 watches' ;;
  esac
}
