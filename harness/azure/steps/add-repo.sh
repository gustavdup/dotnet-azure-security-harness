# shellcheck shell=bash
# Command add-repo OWNER/REPO (3.4.0): one more product repo on an existing install. Its own federated
# credential on the existing identity, its GitHub environment (limited to the default branch before the
# credential) and the five variables plus HARNESS_AZURE_SCHEMA; then step github-alerts again, so the
# missed-run rules list the new repo (its expected repos are GITHUB_REPO and every repo with a credential).
# Never redeploys core or notify: no action group re-sends "you were added", setup.env is not changed
# (GITHUB_REPO stays the first repo). The federated credential write and the rule writes are operations
# W-4 watches: it pages once. Contract in steps/_registry.sh.

cmd_add_repo() {
  local new="$1" ga=no
  command -v gh >/dev/null 2>&1 || die "gh is not installed (add-repo needs it; see harness/docs/SETUP-GUIDE.md 0.4)"
  load_install
  REPO="$new"
  REFUSED=""
  step "Plan: add $REPO to the install in $RG (subscription $SUB)"
  CLIENT_ID="$(az identity show $(S) -g "$RG" -n "$ID_NAME" --query clientId -o tsv 2>/dev/null || true)"
  [ -n "$CLIENT_ID" ] || die "identity $ID_NAME not found in $RG: run harness/azure/setup.sh core for the first repo first"
  results_outputs
  { [ -n "$DCR_ENDPOINT" ] && [ -n "$DCR_IMMUTABLE_ID" ]; } || die "deployment $CORE_DEPLOYMENT not found in $RG: run harness/azure/setup.sh core for the first repo first"
  SCHEMA_LEVEL="$(deployed_schema)"
  vars_check "$REPO"
  local env_line subject
  env_line="$(env_text)"
  env_check
  subject="$(oidc_subject 2>/dev/null || echo '(could not read)')"
  if step_built github-alerts && step_installed github-alerts; then ga=yes; fi
  cat <<-PLAN
	 GitHub $env_line (before the credential)
	 Federated credential $(fic_name "$REPO" "$ENVN") on identity $ID_NAME (subject read from GitHub:
	    $subject)
	 GitHub $REPO: variables $VAR_TEXT (the same values as the first repo),
	    HARNESS_AZURE_SCHEMA: $( [ "$SCHEMA_LEVEL" -ge "$SCHEMA_TARGET" ] && echo "$SCHEMA_LEVEL" || echo "not set ($CORE_DEPLOYMENT is at schema $SCHEMA_LEVEL)")
	 Not changed: core ($CORE_DEPLOYMENT), notify (the action groups), the Azure and Entra part, and $CONFIG
	    (GITHUB_REPO stays $(get GITHUB_REPO)).
	PLAN
  if [ "$ga" = yes ]; then
    step "github-alerts: $(kv STITLE github_alerts) (the missed-run rules then list $REPO)"
    step_github_alerts_plan
  else
    say " github-alerts is not installed here (or not built): the missed-run rules list $REPO after the next"
    say "    harness/azure/setup.sh github-alerts."
  fi
  say " Side effect: rule W-4 (page) reports the new federated credential$( [ "$ga" = yes ] && echo ' and the rule writes') once (a new"
  say "    credential on the GitHub identity is one way to write rows as the harness). Tell the on-call person first."
  case "$ENV_STATE" in
    ok|new|empty) ;;
    *) refuse "GitHub environment $ENVN on $REPO: ${ENV_STATE#*: }. Nothing is created. Fix: repo Settings > Environments >
   $ENVN > Deployment branches and tags: Selected branches and tags, with ${ENV_BRANCH:-the default branch} only, then run add-repo again." ;;
  esac
  [ -z "$VAR_PROBLEMS" ] || refuse "GitHub variables that are not this install's:$VAR_PROBLEMS"
  if [ -n "$REFUSED" ]; then say ""; say "REFUSED:$REFUSED"; fi
  if [ "$DRY" = 1 ]; then
    say ""; say "Dry run: nothing changed."
    [ -z "$REFUSED" ] || exit 3
    return 0
  fi
  [ -z "$REFUSED" ] || die "refused (see above); nothing changed"
  if [ "$YES" = 0 ]; then
    local a; printf '\nApply this plan? (yes/no) [no]: ' > "$TTY"; IFS= read -r a < "$TTY" || a=""
    [ "$a" = yes ] || die "not applied"
  fi
  env_guard
  step "Federated credential for $REPO"
  add_fic
  stage_e2
  if [ "$ga" = yes ]; then
    step "Apply github-alerts"; step_github_alerts_apply
    step_github_alerts_check
  fi
  step "Done: $REPO connected"
  say "Run the nightly on $REPO, then check its rows (harness/docs/SETUP-GUIDE.md 2.11 with repo == \"$REPO\")."
}
