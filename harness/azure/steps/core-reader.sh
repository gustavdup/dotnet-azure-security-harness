# shellcheck shell=bash
# Step core-reader (3.4.0, plan 8.4): the read-only estate identity, part core.
# Defines step_core_reader_ask, _plan, _apply, _check, _installed (MANDATORY: the step's prerequisite check
# reads the identity and its credential, not a deployment record) and _access (role and scope lines for
# `setup.sh access`). Contract in steps/_registry.sh.
#
# What it builds (deployment harness-core-reader, harness/azure/core/estate-reader.bicep; tags inside the Bicep):
#   identity   id-<stem>-estate-reader (ESTATE_READER_IDENTITY_NAME), separate from the row-writing id-<stem>-github
#   credential ONE federated credential: ESTATE_REPO (the harness repo), environment ESTATE_ENVIRONMENT (harness-estate),
#              limited to the default branch BEFORE the credential exists (env_guard, as for harness-main)
#   roles      read only: Monitoring Reader on the subscription and Log Analytics Reader on the workspace (EST-08);
#              Storage Blob Data Reader on the FortiGate backup container (EST-04) only when USES_FORTIGATE=yes and
#              FORTIGATE_BACKUP_STORAGE_ACCOUNT is set. EST-05: its deployment records come with a GitHub token
#              (Deployments read); its web app read is covered by Monitoring Reader (*/read) on the subscription.
#   Entra      the Entra diagnostic settings read needs an Azure role at /providers/Microsoft.aadiam that only a Global
#              Administrator with elevated access can grant: printed, never assigned, unless the signed-in user can
#              assign at that scope AND answers a separate yes at a terminal (never under --yes).
#   GitHub     AZURE_ESTATE_CLIENT_ID, HARNESS_AZURE_TENANT_ID, HARNESS_AZURE_SUBSCRIPTION_ID as variables of environment
#              ESTATE_ENVIRONMENT on ESTATE_REPO (never repo variables; HARNESS_AZURE_CLIENT_ID is never touched).
# Locals REPO, ENVN and ID_NAME shadow the globals inside these functions (bash scope is dynamic), so env_check,
# env_guard, oidc_subject and fic_for_subject act on the estate repo, environment and identity.

core_reader_vars() {  # ER_* values of this step; no Azure or GitHub call
  ER_REPO="$(estate_repo)"   # asked (ESTATE_REPO, the harness repo); never another repo by default (round 2 B1)
  ER_ENV="$(get ESTATE_ENVIRONMENT)"; ER_ENV="${ER_ENV:-harness-estate}"
  put_default ESTATE_READER_IDENTITY_NAME "id-$STEM-estate-reader"
  ER_ID="$(get ESTATE_READER_IDENTITY_NAME)"
  ER_DEPLOY="${SDEPLOY_core_reader:-}"; ER_DEPLOY="${ER_DEPLOY:-harness-core-reader}"
  ER_TEMPLATE="$ROOT/harness/azure/core/estate-reader.bicep"
  ER_AADIAM=/providers/Microsoft.aadiam
  ER_STORAGE=""; ER_CONTAINER=""
  if [ "$(get USES_FORTIGATE)" = yes ] && [ -n "$(get FORTIGATE_BACKUP_STORAGE_ACCOUNT)" ]; then
    ER_STORAGE="$(get FORTIGATE_BACKUP_STORAGE_ACCOUNT)"
    ER_CONTAINER="$(get FORTIGATE_BACKUP_CONTAINER)"; ER_CONTAINER="${ER_CONTAINER:-fortigate-backups}"
  fi
}

core_reader_storage() {  # read only: ER_STORAGE_ID, ER_CONTAINER_SCOPE, or ER_STORAGE_PROBLEM (one line)
  ER_STORAGE_ID=""; ER_CONTAINER_SCOPE=""; ER_STORAGE_PROBLEM=""
  [ -n "$ER_STORAGE" ] || return 0
  local out
  if ! out="$(az storage account list $(S) --query "[?name=='$ER_STORAGE'].id | [0]" -o tsv 2>&1)"; then
    ER_STORAGE_PROBLEM="the storage accounts of subscription $SUB could not be listed (Reader on the subscription needed)"; return 0
  fi
  ER_STORAGE_ID="$out"
  if [ -z "$ER_STORAGE_ID" ]; then
    ER_STORAGE_PROBLEM="storage account $ER_STORAGE (FORTIGATE_BACKUP_STORAGE_ACCOUNT) is not in subscription $SUB. Create it, or empty the setting to leave EST-04 off"; return 0
  fi
  if ! az storage container-rm show $(S) --storage-account "$ER_STORAGE_ID" --name "$ER_CONTAINER" --query id -o tsv >/dev/null 2>&1; then
    ER_STORAGE_PROBLEM="container $ER_CONTAINER (FORTIGATE_BACKUP_CONTAINER) was not found in storage account $ER_STORAGE. Create it (the FortiGate backups are copied there), then run this step again"; return 0
  fi
  ER_CONTAINER_SCOPE="$ER_STORAGE_ID/blobServices/default/containers/$ER_CONTAINER"
}

core_reader_roles() {  # ER_ROLES: "role|scope|why" lines, every Azure role this step assigns (core_reader_storage first)
  ER_ROLES="$(printf '%s\n' \
    "Monitoring Reader|/subscriptions/$SUB|EST-08: reads the subscription's diagnostic settings (the Activity Log export)" \
    "Log Analytics Reader|$WS_ID|EST-08: counts AzureActivity and AuditLogs rows in the harness workspace")"
  if [ -n "$ER_CONTAINER_SCOPE" ]; then
    ER_ROLES="$(printf '%s\n%s' "$ER_ROLES" \
      "Storage Blob Data Reader|$ER_CONTAINER_SCOPE|EST-04: reads the FortiGate configuration backups (this container only)")"
  fi
}

core_reader_access() {  # print the roles as a table, after core_reader_roles
  local role scope why
  while IFS='|' read -r role scope why; do
    [ -n "$role" ] || continue
    printf '    %-26s %s\n    %-26s   (%s)\n' "$role" "$scope" "" "$why"
  done < <(printf '%s\n' "$ER_ROLES")
}

step_core_reader_access() {  # for setup.sh access (G5): "role<TAB>scope" per role this step assigns, Entra last
  core_reader_vars; core_reader_storage; core_reader_roles
  printf '%s\n' "$ER_ROLES" | awk -F'|' 'NF {print $1 "\t" $2}'
  printf 'Reader\t%s\n' "$ER_AADIAM"
}

core_reader_identity() {  # read only: ER_CLIENT, ER_PRINCIPAL of the identity, empty when it does not exist
  ER_CLIENT="$(az identity show $(S) -g "$RG" -n "$ER_ID" --query clientId -o tsv 2>/dev/null || true)"
  ER_PRINCIPAL="$(az identity show $(S) -g "$RG" -n "$ER_ID" --query principalId -o tsv 2>/dev/null || true)"
}

core_reader_subjects() {  # read only: the federated credential subjects on the identity, one per line
  az identity federated-credential list $(S) -g "$RG" --identity-name "$ER_ID" --query "[].subject" -o tsv 2>/dev/null || true
}

core_reader_env_var() {  # core_reader_env_var NAME: value of the environment variable; status 0 set, 3 not set, 1 unreadable
  local out
  if out="$(gh variable get "$1" --env "$ER_ENV" --repo "$ER_REPO" 2>&1)"; then printf '%s' "$out"; return 0; fi
  case "$out" in *"was not found"*|*"HTTP 404"*) return 3 ;; esac
  return 1
}

core_reader_vars_text() {  # ER_VARS_TEXT (plan line) and ER_VARS_PROBLEM; ENV_STATE from env_check first
  local v cur rc want state
  ER_VARS_TEXT=""; ER_VARS_PROBLEM=""
  for v in AZURE_ESTATE_CLIENT_ID HARNESS_AZURE_TENANT_ID HARNESS_AZURE_SUBSCRIPTION_ID; do
    case "$v" in AZURE_ESTATE_CLIENT_ID) want="$ER_CLIENT" ;; HARNESS_AZURE_TENANT_ID) want="$(get TENANT_ID)" ;; *) want="$SUB" ;; esac
    if [ "$ENV_STATE" = new ]; then state=new
    else
      rc=0; cur="$(core_reader_env_var "$v")" || rc=$?
      if [ "$rc" = 3 ]; then state=new
      elif [ "$rc" != 0 ]; then state=UNREADABLE
        ER_VARS_PROBLEM="$v on environment $ER_ENV of $ER_REPO could not be read (gh signed in as a repo admin?): setup does not write a variable it cannot see"
      elif [ -n "$want" ] && [ "$cur" = "$want" ]; then state=unchanged
      else state="changed from $(var_mask "$cur")"; fi
    fi
    ER_VARS_TEXT="$ER_VARS_TEXT $v ($state),"
  done
  ER_VARS_TEXT="${ER_VARS_TEXT%,}"; ER_VARS_TEXT="${ER_VARS_TEXT# }"
}

core_reader_entra_state() {  # read only: ER_ENTRA = granted|missing|unreadable, ER_ENTRA_ROLES
  ER_ENTRA=missing; ER_ENTRA_ROLES=""
  if [ -z "$ER_PRINCIPAL" ]; then return 0; fi
  local out
  if ! out="$(az role assignment list $(S) --scope "$ER_AADIAM" --query "[?principalId=='$ER_PRINCIPAL'].roleDefinitionName" -o tsv 2>&1)"; then
    ER_ENTRA=unreadable; return 0
  fi
  ER_ENTRA_ROLES="$(printf '%s' "$out" | tr '\n' ',' | sed 's/,$//')"
  [ -z "$ER_ENTRA_ROLES" ] || ER_ENTRA=granted
}

core_reader_ga_text() {  # the Global Administrator's one-time assignment (Group V: Entra half of EST-08)
  local p="${ER_PRINCIPAL:-<principal id of $ER_ID, shown after the first apply>}"
  say "    Entra diagnostic settings read (EST-08, Entra half) needs an Azure role at $ER_AADIAM:"
  say "    Reader, or a custom role with microsoft.aadiam/diagnosticSettings/read. A Global Administrator grants it"
  say "    once, after elevating access; setup does not assign roles at that scope:"
  say "      1. Entra admin center > Identity > Overview > Properties > Access management for Azure resources: Yes; sign in again"
  say "      2. az role assignment create --assignee-object-id $p --assignee-principal-type ServicePrincipal --role Reader --scope $ER_AADIAM"
  say "      3. Set Access management for Azure resources back to No (removes the elevated access)"
  say "    Until then EST-08 reports its Entra half as NOT_CONFIGURED (a warning), never as a failure."
}

core_reader_can_assign_entra() {  # read only: the signed-in user holds Owner or User Access Administrator over /providers/Microsoft.aadiam
  local me roles
  me="$(az ad signed-in-user show --query id -o tsv 2>/dev/null)" || return 1
  [ -n "$me" ] || return 1
  roles="$(az role assignment list $(S) --scope "$ER_AADIAM" --include-inherited --query "[?principalId=='$me'].roleDefinitionName" -o tsv 2>/dev/null)" || return 1
  grep -Eqx 'Owner|User Access Administrator' <<< "$roles"   # no pipe: SIGPIPE under pipefail (review r13 I1)
}

core_reader_subject_ok() {  # core_reader_subject_ok SUBJECT: the subject is ESTATE_REPO's environment ESTATE_ENVIRONMENT
  local norm
  norm="$(printf '%s' "$1" | sed -nE 's#^repo:([A-Za-z0-9_.-]+)(@[0-9]+)?/([A-Za-z0-9_.-]+)(@[0-9]+)?:environment:(.+)$#\1/\3 \5#p')"
  [ -n "$norm" ] && [ "$(lc "$norm")" = "$(lc "$ER_REPO $ER_ENV")" ]
}

step_core_reader_ask() {
  ask_step_keys core-reader
  # ESTATE_REPO belongs to github-alerts; core-reader alone asks it too (round 2 B1).
  case " ${STEP_LIST:-} " in *" github-alerts "*) ;; *) ask_key ESTATE_REPO ;; esac
  # Recorded name: derived from the stem (the stem needs the subscription and group, asked before this).
  put_default ESTATE_READER_IDENTITY_NAME "id-$(install_stem "$(get SUBSCRIPTION_ID)" "$(get RESOURCE_GROUP)")-estate-reader"
}

step_core_reader_plan() {
  local REPO ENVN ID_NAME subject s other=""
  core_reader_vars; REPO="$ER_REPO"; ENVN="$ER_ENV"; ID_NAME="$ER_ID"
  if [ -z "$ER_REPO" ]; then
    refuse "core-reader: ESTATE_REPO is empty. Set it to the harness repo (OWNER/REPO, the repo that runs estate-github, estate-azure and estate-watch) in $CONFIG, or answer it when asked; the estate reader never goes to another repo"
    return 0
  fi
  core_reader_identity
  say "    identity      $ER_ID in $RG ($( [ -n "$ER_CLIENT" ] && echo exists || echo new)), deployment $ER_DEPLOY, tags harness-part=core (inside the template)"
  say "    environment   $(env_text) (repo $ER_REPO)"
  env_check   # again in this shell: env_text ran in a subshell, ENV_STATE is needed below
  case "$ENV_STATE" in ok|new|empty) ;; *) refuse "core-reader: GitHub environment $ER_ENV on $ER_REPO: ${ENV_STATE#*: }. Fix: repo Settings > Environments > $ER_ENV > Deployment branches and tags: Selected, $ENV_BRANCH only" ;; esac
  if subject="$(oidc_subject 2>/dev/null)" && [ -n "$subject" ]; then
    say "    credential    $(fic_name "$ER_REPO" "$ER_ENV"): $subject (the only one: no other repo, branch or environment can log in as it)"
  else
    subject=""
    refuse "core-reader: the OIDC subject of $ER_REPO could not be read (gh signed in, repo-baseline present?)"
  fi
  if [ -n "$ER_CLIENT" ]; then
    while IFS= read -r s; do
      [ -n "$s" ] || continue
      [ "$s" = "$subject" ] || core_reader_subject_ok "$s" || other="$other $s"
    done < <(core_reader_subjects)
    [ -z "$other" ] || refuse "core-reader: $ER_ID has another federated credential (subject${other}). The estate identity trusts one environment only: remove it (az identity federated-credential delete), then run this step again"
  fi
  core_reader_storage
  [ -z "$ER_STORAGE_PROBLEM" ] || refuse "core-reader: $ER_STORAGE_PROBLEM"
  core_reader_roles
  say "    roles (read only, each with its scope):"
  core_reader_access
  if [ -z "$ER_STORAGE" ]; then
    say "    (no storage role: EST-04 is off, USES_FORTIGATE=$(get USES_FORTIGATE), FORTIGATE_BACKUP_STORAGE_ACCOUNT empty)"
  fi
  core_reader_entra_state
  case "$ER_ENTRA" in
    granted) say "    Entra         already granted at $ER_AADIAM ($ER_ENTRA_ROLES)" ;;
    *) core_reader_ga_text ;;
  esac
  core_reader_vars_text
  say "    GitHub        variables of environment $ER_ENV on $ER_REPO: $ER_VARS_TEXT"
  [ -z "$ER_VARS_PROBLEM" ] || refuse "core-reader: $ER_VARS_PROBLEM"
  say "    by hand       EST-05 reads deployment records with a GitHub token (the web apps through Monitoring Reader): set secret ESTATE_DEPLOYMENTS_TOKEN on"
  say "                  environment $ER_ENV (Deployments read on the repos in .harness/estate.yml repos:). Setup never handles secrets."
  say "    NOTE          the federated credential write pages the on-call owner through W-4, and the role assignments"
  say "                  raise N-5 (notify): tell them first."
}

step_core_reader_apply() {
  local REPO ENVN ID_NAME subject fic pf t
  core_reader_vars; REPO="$ER_REPO"; ENVN="$ER_ENV"; ID_NAME="$ER_ID"
  # The environment is limited to the default branch before the credential exists (or the run stops here).
  env_guard
  core_reader_storage
  [ -z "$ER_STORAGE_PROBLEM" ] || die "refused: $ER_STORAGE_PROBLEM"
  subject="$(oidc_subject)" || die "could not read the OIDC subject for $ER_REPO (gh signed in?)"
  [ -n "$subject" ] || die "could not read the OIDC subject for $ER_REPO (empty)"
  # A credential that already has this subject keeps its name (Azure refuses a second one with the same subject).
  fic="$(fic_for_subject "$subject" || true)"; fic="${fic:-$(fic_name "$ER_REPO" "$ER_ENV")}"   # no identity yet: none
  step "core-reader: identity $ER_ID, credential $fic ($subject), read roles"
  t="$(tags_json core)" || exit 1
  pf="$(run_tmp)"
  python3 -I -c 'if True:
      import json, sys
      pf, tags, ident, fic, subject, ws, stem, account, container, account_id = sys.argv[1:11]
      p = {"identityName": ident, "tags": json.loads(tags), "credentialName": fic, "credentialSubject": subject,
           "workspaceName": ws, "stem": stem}
      if account:
          parts = account_id.split("/")
          p.update(backupStorageAccountName=account, backupContainerName=container,
                   backupStorageSubscriptionId=parts[2], backupStorageResourceGroup=parts[4])
      doc = {"$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentParameters.json#",
             "contentVersion": "1.0.0.0", "parameters": {k: {"value": v} for k, v in p.items()}}
      open(pf, "w").write(json.dumps(doc, indent=2))
    ' "$pf" "$t" "$ER_ID" "$fic" "$subject" "$WS" "$STEM" "$ER_STORAGE" "$ER_CONTAINER" "$ER_STORAGE_ID"
  if ! az deployment group create $(S) -g "$RG" -n "$ER_DEPLOY" -f "$ER_TEMPLATE" -p @"$pf" -o none; then
    rm -f "$pf"; die "deployment $ER_DEPLOY failed (see above); the GitHub variables were not changed"
  fi
  rm -f "$pf"
  ER_CLIENT="$(az deployment group show $(S) -g "$RG" -n "$ER_DEPLOY" --query properties.outputs.clientId.value -o tsv)"
  ER_PRINCIPAL="$(az deployment group show $(S) -g "$RG" -n "$ER_DEPLOY" --query properties.outputs.principalId.value -o tsv)"
  [ -n "$ER_CLIENT" ] && [ -n "$ER_PRINCIPAL" ] || die "deployment $ER_DEPLOY gave no clientId or principalId"
  say "   identity $ER_ID: client id $ER_CLIENT"
  # Environment variables only: the estate-azure workflow's estate job (environment $ER_ENV) reads them; no
  # other job or repo sees them. HARNESS_AZURE_CLIENT_ID (the row login) is never touched here.
  gh variable set AZURE_ESTATE_CLIENT_ID --env "$ER_ENV" --repo "$ER_REPO" --body "$ER_CLIENT" \
    || die "could not set AZURE_ESTATE_CLIENT_ID on environment $ER_ENV of $ER_REPO"
  gh variable set HARNESS_AZURE_TENANT_ID --env "$ER_ENV" --repo "$ER_REPO" --body "$(get TENANT_ID)" \
    || die "could not set HARNESS_AZURE_TENANT_ID on environment $ER_ENV of $ER_REPO"
  gh variable set HARNESS_AZURE_SUBSCRIPTION_ID --env "$ER_ENV" --repo "$ER_REPO" --body "$SUB" \
    || die "could not set HARNESS_AZURE_SUBSCRIPTION_ID on environment $ER_ENV of $ER_REPO"
  say "   variables of environment $ER_ENV on $ER_REPO: AZURE_ESTATE_CLIENT_ID, HARNESS_AZURE_TENANT_ID, HARNESS_AZURE_SUBSCRIPTION_ID"
  core_reader_entra_apply
}

core_reader_entra_apply() {  # the Entra read: assigned only by a user who can, after a separate yes at a terminal
  core_reader_entra_state
  if [ "$ER_ENTRA" = granted ]; then say "   Entra read: granted at $ER_AADIAM ($ER_ENTRA_ROLES)"; return 0; fi
  if [ "$NOASK" = 0 ] && core_reader_can_assign_entra; then
    local a
    printf '\nYour account can assign roles at %s. Assign Reader there to %s now (the Entra diagnostic settings read)? (yes/no) [no]: ' \
      "$ER_AADIAM" "$ER_ID" > "$TTY"
    IFS= read -r a < "$TTY" || a=""
    if [ "$a" = yes ]; then
      if az role assignment create --assignee-object-id "$ER_PRINCIPAL" --assignee-principal-type ServicePrincipal \
          --role Reader --scope "$ER_AADIAM" -o none; then
        say "   Entra read: Reader assigned at $ER_AADIAM. Remove your elevated access now if you elevated for this."
        return 0
      fi
      say "   WARNING: the assignment at $ER_AADIAM failed (see above)."
    fi
  fi
  say "   Entra read: NOT granted yet (a warning, not an error). For the Global Administrator:"
  core_reader_ga_text
}

step_core_reader_check() {
  local REPO ENVN ID_NAME subject s n=0 bad="" role scope why have extra=""
  core_reader_vars; REPO="$ER_REPO"; ENVN="$ER_ENV"; ID_NAME="$ER_ID"
  core_reader_identity
  [ -n "$ER_PRINCIPAL" ] || die "check: identity $ER_ID not found in $RG"
  subject="$(oidc_subject)" || die "check: could not read the OIDC subject for $ER_REPO"
  while IFS= read -r s; do
    [ -n "$s" ] || continue
    n=$((n + 1)); [ "$s" = "$subject" ] || bad="$bad $s"
  done < <(core_reader_subjects)
  [ "$n" -ge 1 ] || die "check: $ER_ID has no federated credential"
  [ -z "$bad" ] || die "check: $ER_ID trusts more than $subject:$bad"
  env_check
  [ "$ENV_STATE" = ok ] || die "check: environment $ER_ENV on $ER_REPO is not limited to the default branch: ${ENV_STATE#*: }"
  local cur; cur="$(core_reader_env_var AZURE_ESTATE_CLIENT_ID)" || cur=""
  [ "$cur" = "$ER_CLIENT" ] || die "check: AZURE_ESTATE_CLIENT_ID on environment $ER_ENV of $ER_REPO is not $ER_CLIENT"
  core_reader_storage; core_reader_roles
  have="$(az role assignment list $(S) --all --query "[?principalId=='$ER_PRINCIPAL'].[roleDefinitionName, scope]" -o tsv 2>/dev/null)" \
    || die "check: could not list the role assignments of $ER_ID"
  step "Access check: $ER_ID (read only, every role this step added, with its scope)"
  local missing=""
  while IFS='|' read -r role scope why; do
    [ -n "$role" ] || continue
    if printf '%s\n' "$have" | awk -F'\t' -v r="$role" -v s="$(lc "$scope")" '$1 == r && tolower($2) == s {f = 1} END {exit !f}'; then
      printf '    OK       %-26s %s\n' "$role" "$scope"
    else
      printf '    MISSING  %-26s %s\n' "$role" "$scope"; missing="$missing $role"
    fi
  done < <(printf '%s\n' "$ER_ROLES")
  while IFS="$(printf '\t')" read -r role scope; do
    [ -n "$role" ] || continue
    [ "$(lc "$scope")" != "$(lc "$ER_AADIAM")" ] || continue   # the Entra read: reported below
    printf '%s\n' "$ER_ROLES" | awk -F'|' -v r="$role" -v s="$(lc "$scope")" '$1 == r && tolower($2) == s {f = 1} END {exit !f}' \
      || extra="$extra$(printf '\n    EXTRA    %s %s' "$role" "$scope")"
  done < <(printf '%s\n' "$have")
  core_reader_entra_state
  case "$ER_ENTRA" in
    granted) printf '    OK       %-26s %s\n' "$ER_ENTRA_ROLES" "$ER_AADIAM" ;;
    unreadable) printf '    WARN     %-26s %s (could not be read: a Global Administrator can confirm it)\n' "Reader" "$ER_AADIAM" ;;
    *) printf '    WARN     %-26s %s (not granted: EST-08 Entra half is NOT_CONFIGURED)\n' "Reader" "$ER_AADIAM" ;;
  esac
  if [ -n "$extra" ]; then
    say "    WARNING: $ER_ID holds roles this step did not add (least privilege: remove them unless you added them on purpose):$extra"
  fi
  [ "$ER_ENTRA" = granted ] || core_reader_ga_text
  say "    Temporary rights to remove now: a Global Administrator's elevated access (Access management for Azure"
  say "    resources: No) once the Entra role is assigned; Owner or User Access Administrator that was granted to you only"
  say "    for this setup. The estate identity itself keeps only the roles above."
  say "    By hand: secret ESTATE_DEPLOYMENTS_TOKEN on environment $ER_ENV (EST-05; a GitHub token, never set by setup)."
  [ -z "$missing" ] || die "check: $ER_ID is missing role(s):$missing (role assignments can take a few minutes; run harness/azure/setup.sh core-reader again)"
}

step_core_reader_installed() {  # 0: the identity exists with the credential for ESTATE_REPO's estate environment; 1: not; 2: unreadable
  core_reader_vars
  local out s
  if ! out="$(az identity federated-credential list $(S) -g "$RG" --identity-name "$ER_ID" --query "[].subject" -o tsv 2>&1)"; then
    case "$out" in *ResourceNotFound*|*ResourceGroupNotFound*|*"could not be found"*|*"was not found"*) return 1 ;; esac
    return 2
  fi
  while IFS= read -r s; do
    if core_reader_subject_ok "$s"; then return 0; fi
  done < <(printf '%s\n' "$out")
  return 1
}
