# shellcheck shell=bash
# Step core (3.4.0, part core): resource group, workspace, the identity GitHub signs in with and its
# federated credential, harness/azure/core/results.bicep (table HarnessResults_CL, DCR; deployment
# harness-core), the role on the DCR, and the GitHub variables. Contract in steps/_registry.sh.
# Installed: the default (deployment harness-core with provisioningState Succeeded).
#
# Guards ported from the 3.3.1 full run (none may be lost):
#   env_guard       the GitHub environment is limited to the default branch before any credential
#                   (plan: REFUSED; apply: checked again just before the identity, lib/github.sh)
#   vars_check      every GitHub variable is read before it is written (UNREADABLE: REFUSED); 4.0.0: the
#                   harness's own names only (HARNESS_AZURE_*), so a repo's own AZURE_* is never touched
#   retention_guard retention is never lowered without --lower-retention (below)
#   placement       subscription, tenant and resource group from setup.env only with --yes (lib/common.sh)
#   names           a group that cannot be listed stops before anything is saved (lib/names.sh derive)

# Retention is never lowered without --lower-retention: shrinking it deletes rows. The current
# workspace and HarnessResults_CL retention are read (read only); an empty setting takes the
# current value, a lower one is raised to it. (Moved from 3.3.1 setup.sh unchanged.)
retention_guard() {
  RETENTION_NOTES=""
  local cur_ws cur_tab want
  cur_ws="$(az monitor log-analytics workspace show $(S) -g "$RG" -n "$WS" --query retentionInDays -o tsv 2>/dev/null || true)"
  cur_tab="$(az monitor log-analytics workspace table show $(S) -g "$RG" --workspace-name "$WS" -n HarnessResults_CL --query retentionInDays -o tsv 2>/dev/null || true)"
  case "$cur_ws" in ''|*[!0-9]*) cur_ws="" ;; esac
  case "$cur_tab" in ''|*[!0-9]*) cur_tab="" ;; esac
  if [ -n "$cur_ws" ] && [ "$(get WORKSPACE_MODE)" != existing ]; then
    want="$(get RETENTION_DAYS)"
    if [ -z "$want" ]; then put RETENTION_DAYS "$cur_ws"
    elif [ "$want" -lt "$cur_ws" ] && [ "$LOWER_RETENTION" = 0 ]; then
      put RETENTION_DAYS "$cur_ws"
      RETENTION_NOTES="$RETENTION_NOTES
   Workspace retention stays $cur_ws days (setup.env asks for $want; --lower-retention to shrink it, which deletes older rows)."
    fi
  fi
  if [ -n "$cur_tab" ]; then
    want="$(get HARNESS_TABLE_RETENTION_DAYS)"
    if [ -z "$want" ]; then put HARNESS_TABLE_RETENTION_DAYS "$(( cur_tab > $(table_days_default) ? cur_tab : $(table_days_default) ))"
    elif [ "$want" -lt "$cur_tab" ] && [ "$LOWER_RETENTION" = 0 ]; then
      put HARNESS_TABLE_RETENTION_DAYS "$cur_tab"
      RETENTION_NOTES="$RETENTION_NOTES
   HarnessResults_CL retention stays $cur_tab days (setup.env asks for $want; --lower-retention to shrink it, which deletes older rows)."
    fi
  fi
  [ -z "$RETENTION_NOTES" ] || say "NOTE: retention is not lowered:$RETENTION_NOTES"
}

core_table_days() { local d; d="$(get HARNESS_TABLE_RETENTION_DAYS)"; printf '%s' "${d:-$(table_days_default)}"; }

other_w4_warning() {  # once per run: another install's W-4 pages on every write in this subscription
  [ "${OTHER_W4_SHOWN:-no}" = no ] || return 0
  OTHER_W4_SHOWN=yes
  local o; o="$(other_w4)"
  [ -n "${o// /}" ] || return 0
  say "WARNING: another harness install in this subscription (resource group: $o) has W-4, a"
  say "   subscription-wide AzureActivity rule (sev 0, pages). This run writes resources W-4 watches, so that"
  say "   install's on-call is paged. Tell them first, or have them disable its W-4 rule for the run and turn it back on after."
}

step_core_plan() {
  retention_guard
  print_names
  other_w4_warning
  vars_check "$REPO"
  local env_line subject
  env_line="$(env_text)"
  env_check
  subject="$(oidc_subject 2>/dev/null || echo '(could not read)')"
  cat <<-EOF
	 Resource group $RG ($LOC$( [ -n "$RG_EXISTS" ] && echo ', exists' || echo ', new')) and workspace $WS, $(get RETENTION_DAYS) days default retention$( [ "$(get WORKSPACE_MODE)" = existing ] && echo ' (existing workspace, kept)')
	 GitHub $env_line (before any credential)
	 Managed identity $ID_NAME and its federated credential for environment $ENVN of $REPO
	    (subject read from GitHub: $subject)
	 harness/azure/core/results.bicep (deployment $CORE_DEPLOYMENT, revision $(kv SREV core)): table HarnessResults_CL (schema $SCHEMA_TARGET, kept $(core_table_days) days),
	    DCR $DCR_NAME, Monitoring Metrics Publisher for $ID_NAME on the DCR only
	 GitHub $REPO: variables $VAR_TEXT,
	    HARNESS_AZURE_SCHEMA=$SCHEMA_TARGET (after the core deployment succeeds)
	    HARNESS_AZURE_SCHEMA=$SCHEMA_TARGET also on the other connected repos: $(other_repos_text)
	 Cost: Log Analytics ingestion (small for the harness), harness rows kept $(core_table_days) days (beyond 31 days
	    about USD 0.10 per GB a month, cents for the harness).
	EOF
  case "$ENV_STATE" in
    ok|new|empty) ;;
    *) refuse "GitHub environment $ENVN on $REPO: ${ENV_STATE#*: }. The federated credential trusts every job that
   names $ENVN, so it must be limited to ${ENV_BRANCH:-the default branch} first. Nothing is created in Azure. Fix: repo Settings >
   Environments > $ENVN > Deployment branches and tags: Selected branches and tags, with ${ENV_BRANCH:-the default branch} only
   (or repo-baseline apply, harness/docs/SETUP-GUIDE.md 1.3), then run setup.sh again." ;;
  esac
  [ -z "$VAR_PROBLEMS" ] || refuse "GitHub variables that could not be read:$VAR_PROBLEMS"
}

core_group_workspace() {  # 3.3.1 stage A: every call retried once (a transient "Not Found" on a re-run, item 18)
  step "Resource group $RG and workspace $WS"
  if [ "$(get WORKSPACE_MODE)" = existing ]; then
    retry_once az monitor log-analytics workspace show $(S) -g "$RG" -n "$WS" --query provisioningState -o tsv
    return
  fi
  # An existing group is left as it is (its tags may be someone else's); a new one gets the core tags.
  # shellcheck disable=SC2086
  [ -n "$RG_EXISTS" ] || retry_once az group create $(S) -n "$RG" -l "$LOC" --tags $TAGS_CLI -o none
  # shellcheck disable=SC2086
  retry_once az monitor log-analytics workspace create $(S) -g "$RG" -n "$WS" -l "$LOC" --retention-time "$(get RETENTION_DAYS)" \
    --tags $TAGS_CLI --query provisioningState -o tsv
}

core_deploy() {  # core_deploy TAGS-JSON: harness/azure/core/results.bicep as deployment harness-core
  step "Table and DCR (harness/azure/core/results.bicep, deployment $CORE_DEPLOYMENT)"
  local pf; pf="$(mktemp)"; chmod 600 "$pf"; TMPFILES="$TMPFILES $pf"
  P_WS="$WS" P_LOC="$LOC" P_RET="$(core_table_days)" P_DCR="$DCR_NAME" P_TAGS="$1" P_REV="$(kv SREV core)" \
  python3 -I - "$pf" <<-'PY'
	import json, os, sys
	E = os.environ
	p = {"workspaceName": E["P_WS"], "location": E["P_LOC"], "harnessPrincipalId": "", "retentionDays": int(E["P_RET"]),
	     "dcrName": E["P_DCR"], "tags": json.loads(E["P_TAGS"]), "stepRevision": int(E["P_REV"] or 0)}
	json.dump({"$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentParameters.json#",
	           "contentVersion": "1.0.0.0", "parameters": {k: {"value": v} for k, v in p.items()}}, open(sys.argv[1], "w"), indent=1)
	PY
  az deployment group create $(S) -g "$RG" -n "$CORE_DEPLOYMENT" -f "$ROOT/harness/azure/core/results.bicep" -p @"$pf" \
    --query properties.provisioningState -o tsv
}

step_core_apply() {
  TAGS_CLI="$(tags_cli core)"
  local tags; tags="$(tags_json core)"
  save_config                 # retention_guard may have raised a retention in the plan
  env_guard                   # before any identity or federated credential (dies when not limited)
  core_group_workspace
  stage_e1                    # identity (tags $TAGS_CLI) and the federated credential: CLIENT_ID, PRINCIPAL_ID
  core_deploy "$tags"
  results_outputs
  { [ -n "$DCR_ENDPOINT" ] && [ -n "$DCR_IMMUTABLE_ID" ] && [ -n "$DCR_RESOURCE_ID" ]; } \
    || die "deployment $CORE_DEPLOYMENT has no DCR outputs; nothing was set on GitHub"
  SCHEMA_LEVEL="$(deployed_schema)"
  # The GitHub identity may write to this DCR only (not the workspace, not the group).
  az role assignment create $(S) --assignee-object-id "$PRINCIPAL_ID" --assignee-principal-type ServicePrincipal \
    --role "Monitoring Metrics Publisher" --scope "$DCR_RESOURCE_ID" -o none
  say "   Monitoring Metrics Publisher for $ID_NAME on $DCR_NAME"
  stage_e2                    # the five variables (read again first) and HARNESS_AZURE_SCHEMA on $REPO
  set_schema_other_repos
}

step_core_check() {
  results_outputs
  [ -n "$DCR_IMMUTABLE_ID" ] || die "check: deployment $CORE_DEPLOYMENT has no dcrImmutableId output"
  local v; v="$(var_get "$REPO" AZURE_MONITOR_DCR_ID)" || die "check: AZURE_MONITOR_DCR_ID on $REPO could not be read"
  [ "$v" = "$DCR_IMMUTABLE_ID" ] || die "check: AZURE_MONITOR_DCR_ID on $REPO is not this install's DCR"
  say "   core: DCR $DCR_NAME, variables on $REPO set (schema $(deployed_schema))"
  say "   Next: run the nightly on $REPO (Actions > Repo nightly check > Run workflow), then check its rows"
  say "   (harness/docs/SETUP-GUIDE.md 2.11)."
}
