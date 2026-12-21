# shellcheck shell=bash
# Step estate-dashboard (3.4.0, part estate "Azure and Entra"): the "Azure and Entra" dashboard,
# harness/azure/estate/dashboard.bicep, deployment harness-estate-dashboard. Contract in
# steps/_registry.sh. Sourced: functions only.
#
# The dashboard is the team's after install: a harness upgrade never redeploys it. Run again by name
# it is REFUSED unless --replace (overwrite it with the shipped one; changes made in the portal are
# lost). Inside a longer run (all) an installed dashboard is kept and skipped.
# It also deploys the workspace function HarnessSignin() with the VPN log source RECORDED in setup.env
# (VPN_LOG_SOURCE, default none), never a fixed none: a redeploy must not switch the VPN source off
# (G8 contract; estate-vpn changes the source).

ESTATE_DASHBOARD_DEPLOYMENT=harness-estate-dashboard

estate_vpn_source() {  # the recorded VPN_LOG_SOURCE, empty as none
  local s; s="$(get VPN_LOG_SOURCE)"; printf '%s' "${s:-none}"
}
estate_vpn_template_source() {  # the template's source for a VPN_LOG_SOURCE (steps/estate-vpn.sh when it is there)
  if declare -F vpn_template_source >/dev/null; then vpn_template_source "$1"; return; fi
  case "$1" in fortigate-*) printf 'fortigate-syslog' ;; *) printf '%s' "$1" ;; esac
}
estate_vpn_table() {  # the forwarder table for a VPN_LOG_SOURCE
  if declare -F vpn_table >/dev/null; then vpn_table "$1"; return; fi
  case "$1" in fortigate-cef) printf 'CommonSecurityLog' ;; *) printf 'Syslog' ;; esac
}

step_estate_dashboard_plan() {
  ESTATE_DASHBOARD_SKIP=0
  local info state when starter src
  info="$(estate_deployment_info "$ESTATE_DASHBOARD_DEPLOYMENT")"
  state="$(printf '%s' "$info" | cut -f1)"; when="$(printf '%s' "$info" | cut -f2 | cut -c1-10)"; starter="$(printf '%s' "$info" | cut -f3)"
  if [ "$state" = Succeeded ] || rg_has "$DASH_AZURE_ENTRA" Microsoft.Dashboard/dashboards; then
    if [ "$REPLACE" = 1 ]; then
      say " REPLACE: $DASH_AZURE_ENTRA is overwritten with the shipped dashboard (--replace); changes made to it in the portal are lost."
    elif estate_alone estate-dashboard; then
      refuse "the dashboard $DASH_AZURE_ENTRA is installed${when:+ (deployed $when, starter ${starter:-unknown})} and is the team's now: setup never overwrites it. Pass --replace to overwrite it with the shipped one (changes made in the portal are lost)."
      return 0
    else
      say " kept: $DASH_AZURE_ENTRA is installed, the team's; not redeployed (overwrite: harness/azure/setup.sh estate-dashboard --replace)"
      ESTATE_DASHBOARD_SKIP=1
      return 0
    fi
  fi
  src="$(estate_vpn_source)"
  case "$src" in none|entra-signin|fortigate-syslog|fortigate-cef) ;;
    *) refuse "VPN_LOG_SOURCE='$src' in $CONFIG is not none, entra-signin, fortigate-syslog or fortigate-cef" ;;
  esac
  say " harness/azure/estate/dashboard.bicep, deployment $ESTATE_DASHBOARD_DEPLOYMENT: dashboard \"Azure and Entra\" ($DASH_AZURE_ENTRA,"
  say "    Azure Monitor dashboards with Grafana, free) and the workspace function HarnessSignin() with VPN source $src (setup.env;"
  say "    harness/azure/setup.sh estate-vpn changes it)"
  say "    Provider Microsoft.Dashboard is registered first when it is not yet (needs a subscription right)."
}

step_estate_dashboard_apply() {
  if [ "${ESTATE_DASHBOARD_SKIP:-0}" = 1 ]; then say "   estate-dashboard kept (installed, the team's)"; return 0; fi
  register_dashboard_provider
  local tags src
  tags="$(tags_json estate)"
  src="$(estate_vpn_source)"
  az deployment group create $(S) -g "$RG" -n "$ESTATE_DASHBOARD_DEPLOYMENT" -f "$ROOT/harness/azure/estate/dashboard.bicep" \
    -p workspaceName="$WS" azureEntraDashboardName="$DASH_AZURE_ENTRA" actionNeededDashboardName="$DASH_ACTION_NEEDED" \
       healthDashboardName="$DASH_HEALTH" prsActionsDashboardName="$DASH_PRS_ACTIONS" \
       vpnLogSource="$(estate_vpn_template_source "$src")" vpnForwarderTable="$(estate_vpn_table "$src")" \
       vpnEntraApp="$(get VPN_ENTRA_APP)" \
    -p "tags=$tags" --query properties.provisioningState -o tsv
}

step_estate_dashboard_check() {
  if [ "${ESTATE_DASHBOARD_SKIP:-0}" = 1 ]; then return 0; fi
  local st
  st="$(az deployment group show $(S) -g "$RG" -n "$ESTATE_DASHBOARD_DEPLOYMENT" --query properties.provisioningState -o tsv 2>/dev/null || true)"
  [ "$st" = Succeeded ] || die "check: deployment $ESTATE_DASHBOARD_DEPLOYMENT is '${st:-not found}', not Succeeded"
  say "   Azure and Entra: $(dashboard_url "$DASH_AZURE_ENTRA")"
  say "   The dashboard is the team's now: edit it in the portal; upgrades never touch it."
}
