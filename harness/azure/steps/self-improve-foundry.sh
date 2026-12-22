# shellcheck shell=bash
# Command self-improve-foundry (4.0.0, optional, group Z2): harness/azure/selfimprove/foundry.bicep,
# deployment name harness-self-improve-foundry (what-if only). Claude in Microsoft Foundry for self-improvement provider
# foundry: one AI Services account (key auth off), one Claude model deployment, Cognitive Services User
# for the workflow's OIDC identity. 4.0.0 shows the plan only (az deployment group what-if, read only):
# without --dry-run (or plan) it is refused until the owner approves the cost; nothing in this file deploys
# or deletes.
# Contract: steps/_registry.sh. Functions only.

SIF_TEMPLATE="harness/azure/selfimprove/foundry.bicep"

si_foundry_params() {  # writes the parameters file, prints its path
  local f tags; f="$(run_tmp)"
  tags="$(tags_json core)" || exit 1
  python3 -I "$HERE/lib/deploy_params.py" "$f" "location=$LOC" "accountName=$(get SI_FOUNDRY_ACCOUNT)" \
    "modelName=$(get SI_FOUNDRY_MODEL)" "principalId=$(get SI_FOUNDRY_PRINCIPAL_ID)" "tags:json=$tags"
  printf '%s' "$f"
}

cmd_self_improve_foundry() {  # the plan only: az deployment group what-if (read only)
  [ -z "${1:-}" ] || die "self-improve-foundry takes no argument"
  load_install
  if [ -z "$(get SI_FOUNDRY_MODEL)" ]; then put SI_FOUNDRY_MODEL "$(kv KDEF SI_FOUNDRY_MODEL)"; fi
  step "self-improve-foundry: $(kv STITLE self_improve_foundry)"
  say "   $SIF_TEMPLATE -> AI Services account $(get SI_FOUNDRY_ACCOUNT) (key auth off), model $(get SI_FOUNDRY_MODEL),"
  local who; who="$(get SI_FOUNDRY_PRINCIPAL_ID)"
  say "   Cognitive Services User for ${who:-no identity yet (SI_FOUNDRY_PRINCIPAL_ID empty: no role)}"
  say "   Cost: pay as you go per token through Azure Marketplace (Anthropic list prices); no standing charge found in the docs."
  [ -n "$(get SI_FOUNDRY_ACCOUNT)" ] || die "refused: SI_FOUNDRY_ACCOUNT is empty (set it in $CONFIG); nothing changed"
  if [ "$DRY" != 1 ]; then
    die "refused: 4.0.0 never deploys Foundry (the owner approves the cost first). Plan only: harness/azure/setup.sh plan self-improve-foundry"
  fi
  local pf out rc=0
  pf="$(si_foundry_params)" || exit 1
  say "   what-if (read only; nothing is created):"
  out="$(az deployment group what-if $(S) -g "$RG" -n harness-self-improve-foundry -f "$ROOT/$SIF_TEMPLATE" -p @"$pf" \
    --result-format ResourceIdOnly --no-pretty-print -o json 2>&1)" || rc=$?
  if [ "$rc" != 0 ]; then say "   what-if could not run: $(printf '%s' "$out" | head -3 | tr '\n' ' ')"; say ""; say "Dry run: nothing changed."; return 0; fi
  printf '%s' "$out" | python3 -I -c 'import json,sys; [print("     %-8s %s" % (c.get("changeType", "?"), c.get("resourceId", ""))) for c in json.load(sys.stdin).get("changes") or []]' || say "   (what-if output not readable)"
  say ""
  say "Dry run: nothing changed."
}
