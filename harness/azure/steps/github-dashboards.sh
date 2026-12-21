# shellcheck shell=bash
# Step github-dashboards (3.4.0, part github): harness/azure/github/dashboards.bicep, deployment
# harness-github-dashboards. The dashboards Action needed (<DASHBOARD_NAME>-action-needed), Harness
# health (-health) and Pull requests and Actions (-prs-actions); the fourth, Azure and Entra
# (-azure-entra), is the team's (estate-dashboard). Harness-owned: every upgrade redeploys them; a
# dashboard edited in the portal is drift (lib/drift.sh), refused until --overwrite-drift. Dashboards
# are not in W-4's list: this step pages nobody.
# Contract: steps/_registry.sh. Functions only (gpart_lib and gpart_get are in steps/github-alerts.sh).

github_dashboards_names() { printf '%s\n' "$DASH_ACTION_NEEDED" "$DASH_HEALTH" "$DASH_PRS_ACTIONS"; }

step_github_dashboards_plan() {
  gpart_lib
  local state base o
  say "   harness/azure/github/dashboards.bicep -> Azure Monitor dashboards with Grafana (free):"
  say "     $DASH_ACTION_NEEDED \"Action needed\", $DASH_HEALTH \"Harness health\", $DASH_PRS_ACTIONS \"Pull requests and Actions\""
  state="$(az provider show $(S) --namespace Microsoft.Dashboard --query registrationState -o tsv 2>/dev/null || true)"
  if [ "$state" = Registered ]; then say "   Microsoft.Dashboard: registered"
  else say "   Microsoft.Dashboard: not registered ($state); this step registers it (needs a subscription right: Contributor or Owner on the subscription, once)"; fi
  base="$(get DASHBOARD_NAME)"
  for o in "$base-action" "$base-activity"; do
    if rg_has "$o" Microsoft.Dashboard/dashboards; then
      say "   NOTE: dashboard $o has the name of harness 3.3.1 and is not used any more: delete it in the portal once the new ones work."
    fi
  done
  [ "$REPLACE" = 0 ] || say "   --replace: no effect here, the GitHub dashboards are always redeployed (--overwrite-drift sets back a dashboard edited in the portal)."
  drift_plan github-dashboards dashboard
}

github_dashboards_params() {  # writes the parameters file for dashboards.bicep, prints its path
  local f; f="$(mktemp)"; TMPFILES="$TMPFILES $f"
  local tags; tags="$(tags_json github)" || exit 1
  python3 -I "$HERE/lib/deploy_params.py" "$f" "workspaceName=$WS" "location=$LOC" \
    "actionNeededDashboardName=$DASH_ACTION_NEEDED" "healthDashboardName=$DASH_HEALTH" \
    "prsActionsDashboardName=$DASH_PRS_ACTIONS" "azureEntraDashboardName=$DASH_AZURE_ENTRA" \
    "dailyWatchRepos:csv=$(get DAILY_WATCH_REPOS)" "estateRepo=$(get ESTATE_REPO)" "tags:json=$tags"
  printf '%s' "$f"
}

step_github_dashboards_apply() {
  gpart_lib
  register_dashboard_provider
  local pf; pf="$(github_dashboards_params)"
  az deployment group create $(S) -g "$RG" -n "$SDEPLOY_github_dashboards" -f "$HERE/github/dashboards.bicep" -p @"$pf" \
    --query properties.provisioningState -o tsv
  # shellcheck disable=SC2046
  drift_record github-dashboards dashboard $(github_dashboards_names)
}

step_github_dashboards_check() {
  local n st
  for n in $(github_dashboards_names); do
    st="$(az resource show $(S) -g "$RG" --resource-type Microsoft.Dashboard/dashboards -n "$n" --query name -o tsv 2>/dev/null || true)"
    [ -n "$st" ] || die "github-dashboards: dashboard $n not found in $RG after the deployment"
  done
  say "   Dashboards (portal > Monitor > Dashboards with Grafana):"
  dashboard_urls
}
