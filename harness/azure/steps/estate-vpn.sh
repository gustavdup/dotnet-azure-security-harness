# shellcheck shell=bash
# Step estate-vpn (estate part, optional, team-owned after install): VPN sign-in alerts.
# Sourced by harness/azure/setup.sh. Deploys harness/azure/estate/vpn.bicep as deployment
# harness-estate-vpn: the HarnessSignin() function for the chosen source, the VPN rules V-0 to V-6b
# and, for the FortiGate source, the forwarder's data collection rule. Read harness/azure/estate/VPN.md.
#
# Decision D10: nobody knows yet how VPN users sign in, so the source is a setting that can change
# later. Set VPN_LOG_SOURCE in setup.env and run this step again: the function body is replaced, the
# same rules are turned on or off, and nothing is deleted except this step's own forwarder
# association when the FortiGate source is switched off.
#
# Keys (setup-questions.json, step estate-vpn):
#   VPN_LOG_SOURCE         none | entra-signin | fortigate-syslog (default none)
#   VPN_FORWARDER_TABLE    Syslog | CommonSecurityLog (default Syslog; CommonSecurityLog only with Microsoft Sentinel on the workspace)
#   VPN_ENTRA_APP          Entra enterprise app display name of the VPN (entra-signin)
#   VPN_ALLOWED_COUNTRIES  comma list of country names, for example "United States,Canada"
#   VPN_ADMIN_USERS        comma list of user names whose VPN sign-ins send an e-mail (V-6)
#   VPN_WORK_HOURS         HH-HH local, for example 07-19 (V-4)
#   VPN_UTC_OFFSET         whole hours, for example 0 or -5 (V-4)
#   VPN_OPTIONAL_RULES     comma list of rules that are off by default: out-of-hours (V-4), unmanaged-device (V-5)
#   VPN_FORWARDER_MACHINE  resource id of the Linux forwarder (Azure VM or Arc machine), fortigate-syslog
#   VPN_FORWARDER_ASSOCIATED (recorded) the machine this step associated with the forwarder rule

VPN_DEPLOYMENT=harness-estate-vpn
VPN_ASSOCIATION=harness-vpn-forwarder
VPN_SUFFIXES="v0-vpn-log-silent v1-vpn-country-not-allowed v2-vpn-impossible-travel v3-vpn-repeated-failures
v3b-vpn-success-after-failures v4-vpn-out-of-hours v5-vpn-unmanaged-device v6-vpn-admin-user-signin
v6b-firewall-admin-login-abroad"

vpn_get() {  # vpn_get KEY DEFAULT
  local v; v="$(get "$1")"
  printf '%s' "${v:-$2}"
}

vpn_dcr_name() { printf 'dcr-%s-vpn-forwarder' "$STEM"; }

# Every VPN value is checked before it reaches a template or an az command. Prints one REFUSED
# line per problem and returns 1 when there is any.
vpn_validate() {
  local bad=0 src tbl hours off opt
  src="$(vpn_get VPN_LOG_SOURCE none)"
  case "$src" in none|entra-signin|fortigate-syslog) ;;
    *) say "REFUSED: VPN_LOG_SOURCE='$src'. Write none, entra-signin or fortigate-syslog (harness/azure/estate/VPN.md)."; bad=1 ;; esac
  tbl="$(vpn_get VPN_FORWARDER_TABLE Syslog)"
  case "$tbl" in CommonSecurityLog|Syslog) ;;
    *) say "REFUSED: VPN_FORWARDER_TABLE='$tbl'. Write Syslog (plain syslog) or CommonSecurityLog (CEF, only with Microsoft Sentinel on the workspace)."; bad=1 ;; esac
  hours="$(vpn_get VPN_WORK_HOURS 07-19)"
  printf '%s' "$hours" | grep -Eq '^([01]?[0-9]|2[0-3])-([01]?[0-9]|2[0-4])$' \
    || { say "REFUSED: VPN_WORK_HOURS='$hours'. Write the first and the last hour, for example 07-19."; bad=1; }
  off="$(vpn_get VPN_UTC_OFFSET 0)"
  printf '%s' "$off" | grep -Eq '^[+-]?([0-9]|1[0-4])$' \
    || { say "REFUSED: VPN_UTC_OFFSET='$off'. Write whole hours from -12 to 14, for example 0 or -5."; bad=1; }
  for opt in $(vpn_get VPN_OPTIONAL_RULES '' | tr ',' ' '); do
    case "$opt" in out-of-hours|unmanaged-device) ;;
      *) say "REFUSED: VPN_OPTIONAL_RULES has '$opt'. Write out-of-hours, unmanaged-device or both, comma separated."; bad=1 ;; esac
  done
  # Names and lists go into KQL through the template: no quotes, backslashes or brackets.
  local k v
  for k in VPN_ENTRA_APP VPN_ALLOWED_COUNTRIES VPN_ADMIN_USERS; do
    v="$(get "$k")"
    printf '%s' "$v" | grep -Eq '^[A-Za-z0-9 ._@,()&-]*$' \
      || { say "REFUSED: $k has a character that is not allowed (quotes, backslashes and brackets other than ( ) are not)."; bad=1; }
  done
  v="$(get VPN_FORWARDER_MACHINE)"
  [ -z "$v" ] || printf '%s' "$v" | grep -Eiq '^/subscriptions/[0-9a-f-]+/resourceGroups/[A-Za-z0-9._()-]+/providers/(Microsoft\.Compute/virtualMachines|Microsoft\.HybridCompute/machines)/[A-Za-z0-9._-]+$' \
    || { say "REFUSED: VPN_FORWARDER_MACHINE is not the resource id of an Azure VM or an Azure Arc machine."; bad=1; }
  return "$bad"
}

vpn_has_opt() { case ",$(vpn_get VPN_OPTIONAL_RULES ''|tr -d ' ')," in *",$1,"*) return 0 ;; esac; return 1; }

# The source the last estate-vpn run deployed (deployment output), or nothing.
vpn_deployed_source() {
  az deployment group show $(S) -g "$RG" -n "$VPN_DEPLOYMENT" --query properties.outputs.source.value -o tsv 2>/dev/null || true
}

# The rules each source turns on. Mirrors the enabled: lines in vpn.bicep (test_340_vpn.py keeps them equal).
vpn_rules_on() {  # vpn_rules_on SOURCE
  local src="$1" s on=""
  [ "$src" = none ] && return 0
  for s in $VPN_SUFFIXES; do
    case "$s" in
      v1-*) [ -n "$(get VPN_ALLOWED_COUNTRIES)" ] || continue ;;
      v4-*) vpn_has_opt out-of-hours || continue ;;
      v5-*) [ "$src" = entra-signin ] && vpn_has_opt unmanaged-device || continue ;;
      v6-*) [ -n "$(get VPN_ADMIN_USERS)" ] || continue ;;
      v6b-*) [ "$src" = fortigate-syslog ] && [ -n "$(get VPN_ALLOWED_COUNTRIES)" ] || continue ;;
    esac
    on="$on $s"
  done
  printf '%s\n' "${on# }"
}

step_estate_vpn_plan() {
  step "estate-vpn  VPN sign-in alerts (Azure and Entra part, the team's after install)"
  local src old tbl refused=0 on n machine assoc
  vpn_validate || refused=1
  src="$(vpn_get VPN_LOG_SOURCE none)"; tbl="$(vpn_get VPN_FORWARDER_TABLE Syslog)"
  old="$(vpn_deployed_source)"
  machine="$(get VPN_FORWARDER_MACHINE)"; assoc="$(get VPN_FORWARDER_ASSOCIATED)"
  if [ -z "$old" ]; then say " installed       no (deployment $VPN_DEPLOYMENT not found)"
  else say " installed       yes, source $old"; fi
  case "$src" in
    none) say " source          none: the function returns no rows and every VPN rule is deployed off (nothing is deleted)" ;;
    entra-signin) say " source          entra-signin: Entra SigninLogs, app '$(vpn_get VPN_ENTRA_APP '(every Entra sign-in)')'" ;;
    fortigate-syslog) say " source          fortigate-syslog: FortiGate through the forwarder, table $tbl" ;;
  esac
  [ -n "$old" ] && [ "$old" != "$src" ] && say " SWITCH          $old -> $src: the function body is replaced; rules are turned on or off; the panels follow."
  on="$(vpn_rules_on "$src")"; n=$(printf '%s' "$on" | wc -w | tr -d ' ')
  say " rules           9 deployed (alert-$STEM-v*), $n on: ${on:-none}"
  say " routing         V-3b and V-6b page; the others e-mail (notify group)"
  if [ "$src" = entra-signin ] && [ "$(get ENTRA_SIGNIN_LOGS)" != yes ]; then
    say "REFUSED: entra-signin needs SigninLogs in the workspace: set ENTRA_SIGNIN_LOGS='yes' and run 'setup.sh logs' first (needs Entra ID P1; VPN.md 'Do we have Entra ID P1')."
    refused=1
  fi
  if [ "$src" = fortigate-syslog ]; then
    say " forwarder rule  $(vpn_dcr_name) (table $tbl; keeps VPN, user and system events only)"
    # CommonSecurityLog exists only when Microsoft Sentinel is on the workspace (3.4.0, group V).
    if [ "$tbl" = CommonSecurityLog ] && ! az monitor log-analytics workspace table show $(S) -g "$RG" --workspace-name "$WS" \
        -n CommonSecurityLog --query name -o tsv >/dev/null 2>&1; then
      say "REFUSED: VPN_FORWARDER_TABLE='CommonSecurityLog' but the workspace has no such table (it exists only with Microsoft Sentinel on the workspace). Use VPN_FORWARDER_TABLE='Syslog' and 'set format default' on the FortiGate (VPN.md 'Which table')."
      refused=1
    fi
    if [ -n "$machine" ]; then
      say " association     $VPN_ASSOCIATION on ${machine##*/} (Azure Monitor Agent must be on it: VPN.md 'The forwarder')"
    else
      say " association     none yet: set VPN_FORWARDER_MACHINE to the forwarder's resource id and run estate-vpn again"
    fi
  fi
  if [ -n "$assoc" ] && { [ "$src" != fortigate-syslog ] || [ "$assoc" != "$machine" ]; }; then
    say " REMOVE          association $VPN_ASSOCIATION on ${assoc##*/} (no more FortiGate rows arrive, no more ingestion cost)"
    say "                 The rule $(vpn_dcr_name) stays. To delete it by hand:"
    say "                 az monitor data-collection rule delete -g $RG -n $(vpn_dcr_name)"
  fi
  if [ -z "$(get AG_NOTIFY_NAME)" ] || [ -z "$(get AG_PAGE_NAME)" ]; then
    say "REFUSED: the action group names are not set: run 'setup.sh notify' first."; refused=1
  fi
  say " cost            about USD 0.50 a month per rule that is on at 15 minutes (V-0 hourly on Entra), plus the source (VPN.md 'Cost')"
  say " PAGES           this run writes 9 scheduled query rules$([ "$src" = fortigate-syslog ] && printf ' and the data collection rule %s' "$(vpn_dcr_name)"):"
  say "                 W-4 watches those writes, so W-4 pages the on-call person (SMS and voice) once. Tell them before you apply."
  return "$refused"
}

step_estate_vpn_apply() {
  local src tbl hours start end off machine assoc dcr
  vpn_validate >/dev/null || die "estate-vpn: a VPN setting is not valid; run 'setup.sh plan estate-vpn' to see which"
  src="$(vpn_get VPN_LOG_SOURCE none)"; tbl="$(vpn_get VPN_FORWARDER_TABLE Syslog)"
  hours="$(vpn_get VPN_WORK_HOURS 07-19)"; start="$((10#${hours%-*}))"; end="$((10#${hours#*-}))"
  off="$(vpn_get VPN_UTC_OFFSET 0)"; off="${off#+}"
  machine="$(get VPN_FORWARDER_MACHINE)"; assoc="$(get VPN_FORWARDER_ASSOCIATED)"
  local tags
  if declare -F tags_json >/dev/null; then tags="$(tags_json estate)"
  else tags="{\"workload\": \"security-harness\", \"harness-install\": \"$STEM\", \"harness-part\": \"estate\", \"managed-by\": \"team\"}"; fi

  # A machine this step associated before, and the source or the machine changed: stop its rows first.
  if [ -n "$assoc" ] && { [ "$src" != fortigate-syslog ] || [ "$assoc" != "$machine" ]; }; then
    say "   removing the forwarder association on ${assoc##*/}"
    az monitor data-collection rule association delete $(S) --name "$VPN_ASSOCIATION" --resource "$assoc" --yes -o none
    put VPN_FORWARDER_ASSOCIATED ""; save_config
  fi

  az deployment group create $(S) -g "$RG" -n "$VPN_DEPLOYMENT" -f "$ROOT/harness/azure/estate/vpn.bicep" \
    -p workspaceName="$WS" installStem="$STEM" source="$src" forwarderTable="$tbl" \
    -p vpnEntraApp="$(get VPN_ENTRA_APP)" \
    -p "allowedCountries=$(csv_json "$(get VPN_ALLOWED_COUNTRIES)")" "adminUsers=$(csv_json "$(get VPN_ADMIN_USERS)")" \
    -p workStartHour="$start" workEndHour="$end" utcOffsetHours="$off" \
    -p enableOutOfHours="$(vpn_has_opt out-of-hours && echo true || echo false)" \
    -p enableUnmanagedDevice="$(vpn_has_opt unmanaged-device && echo true || echo false)" \
    -p notifyActionGroupName="$(get AG_NOTIFY_NAME)" pageActionGroupName="$(get AG_PAGE_NAME)" \
    -p "tags=$tags" \
    --query properties.provisioningState -o tsv

  if [ "$src" = fortigate-syslog ] && [ -n "$machine" ] && [ "$(get VPN_FORWARDER_ASSOCIATED)" != "$machine" ]; then
    dcr="$(az deployment group show $(S) -g "$RG" -n "$VPN_DEPLOYMENT" --query properties.outputs.forwarderDcrId.value -o tsv)"
    az monitor data-collection rule association create $(S) --name "$VPN_ASSOCIATION" --rule-id "$dcr" --resource "$machine" -o none
    put VPN_FORWARDER_ASSOCIATED "$machine"; save_config
  fi
}

step_estate_vpn_check() {
  local src want got s enabled ok=0
  src="$(vpn_get VPN_LOG_SOURCE none)"
  got="$(vpn_deployed_source)"
  if [ "$got" = "$src" ]; then say "   PASS function HarnessSignin() deployed for source $src"
  else say "   FAIL deployment $VPN_DEPLOYMENT has source '${got:-none found}', setup.env says '$src'"; ok=1; fi
  want=" $(vpn_rules_on "$src") "
  for s in $VPN_SUFFIXES; do
    enabled="$(az monitor scheduled-query show $(S) -g "$RG" -n "alert-$STEM-$s" --query enabled -o tsv 2>/dev/null || echo missing)"
    case "$want" in *" $s "*) [ "$enabled" = true ] || { say "   FAIL alert-$STEM-$s should be on, is $enabled"; ok=1; } ;;
      *) [ "$enabled" = false ] || { say "   FAIL alert-$STEM-$s should be off, is $enabled"; ok=1; } ;; esac
  done
  [ "$ok" = 0 ] && say "   PASS every VPN rule is on or off as the source and settings say"
  if [ "$src" = fortigate-syslog ] && [ -n "$(get VPN_FORWARDER_MACHINE)" ]; then
    say "   NEXT on the forwarder: Azure Monitor Agent installed, the FortiGate sends syslog to it (VPN.md 'The forwarder');"
    say "        then within 10 minutes: HarnessSignin() | where Service == \"heartbeat\" | take 1"
  fi
  return "$ok"
}
