# shellcheck shell=bash
# Step self-improve-foundry (4.0.0, optional, part core, group Z2): harness/azure/selfimprove/foundry.bicep,
# deployment harness-self-improve-foundry. Claude in Microsoft Foundry for self-improvement provider
# foundry: one AI Services account (key auth off), one Claude model deployment, Cognitive Services User
# for the workflow's OIDC identity. 4.0.0 shows the plan only (az deployment group what-if, read only):
# apply is refused until the owner approves the cost; nothing in this file deploys or deletes.
# Contract: steps/_registry.sh. Functions only.

SIF_TEMPLATE="harness/azure/selfimprove/foundry.bicep"

si_foundry_params() {  # writes the parameters file, prints its path
  local f tags; f="$(run_tmp)"
  tags="$(tags_json core)" || exit 1
  python3 -I "$HERE/lib/deploy_params.py" "$f" "location=$LOC" "accountName=$(get SI_FOUNDRY_ACCOUNT)" \
    "modelName=$(get SI_FOUNDRY_MODEL)" "principalId=$(get SI_FOUNDRY_PRINCIPAL_ID)" "tags:json=$tags"
  printf '%s' "$f"
}

step_self_improve_foundry_plan() {
  say "   $SIF_TEMPLATE -> AI Services account $(get SI_FOUNDRY_ACCOUNT) (key auth off), model $(get SI_FOUNDRY_MODEL),"
  local who; who="$(get SI_FOUNDRY_PRINCIPAL_ID)"
  say "   Cognitive Services User for ${who:-no identity yet (SI_FOUNDRY_PRINCIPAL_ID empty: no role)}"
  say "   Cost: pay as you go per token through Azure Marketplace (Anthropic list prices); no standing charge found in the docs."
  if [ -z "$(get SI_FOUNDRY_ACCOUNT)" ]; then refuse "self-improve-foundry: SI_FOUNDRY_ACCOUNT is empty (set it in $CONFIG)"; return 0; fi
  if [ "$DRY" != 1 ]; then
    refuse "self-improve-foundry: 4.0.0 never deploys Foundry (the owner approves the cost first). Plan only: harness/azure/setup.sh plan self-improve-foundry"
    return 0
  fi
  local pf out rc=0
  pf="$(si_foundry_params)" || exit 1
  say "   what-if (read only; nothing is created):"
  out="$(az deployment group what-if $(S) -g "$RG" -n "$SDEPLOY_self_improve_foundry" -f "$ROOT/$SIF_TEMPLATE" -p @"$pf" \
    --result-format ResourceIdOnly --no-pretty-print -o json 2>&1)" || rc=$?
  if [ "$rc" != 0 ]; then say "   what-if could not run: $(printf '%s' "$out" | head -3 | tr '\n' ' ')"; return 0; fi
  printf '%s' "$out" | python3 -I -c 'import json,sys
d = json.load(sys.stdin)
for c in d.get("changes") or []:
    print("     %-8s %s" % (c.get("changeType", "?"), c.get("resourceId", "")))' || say "   (what-if output not readable)"
}

step_self_improve_foundry_apply() {
  die "self-improve-foundry: 4.0.0 never deploys Foundry; only the plan is shown (harness/azure/setup.sh plan self-improve-foundry)"
}

step_self_improve_foundry_check() { :; }
