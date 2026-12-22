# shellcheck shell=bash
# Sourced by harness/azure/setup.sh (3.4.0). GitHub side: environment guard, federated credentials, repo variables, schema level, connected repos.
# Moved from setup.sh byte for byte unless a comment says otherwise; no code runs at source time
# except plain assignments.

oidc_subject() {
  "$ROOT/harness/github/repo-baseline/repo-baseline" oidc --repo "$REPO" --environment "$ENVN" --subject-only
}

fic_name() {  # federated credential name for repo $1 (owner/name) and environment $2
  # 3.3.0 final (R3-18): with 8 characters of a hash of "owner/name:environment", so a-b/c and
  # a/b-c (both github-a-b-c-...) get two names and the second never replaces the first one's subject.
  local n h
  h="$(printf '%s:%s' "$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')" "$2" | python3 -I -c 'import hashlib,sys; print(hashlib.sha256(sys.stdin.buffer.read()).hexdigest()[:8])')"
  n="github-$(printf '%s-%s' "${1/\//-}" "$2" | tr -c 'A-Za-z0-9_-' '-')"
  printf '%s-%s' "${n:0:110}" "$h"
}
fic_for_subject() {  # fic_for_subject SUBJECT: the name of the credential on the identity that has it, or nothing
  az identity federated-credential list $(S) -g "$RG" --identity-name "$ID_NAME" --query "[].[name, subject]" -o tsv 2>/dev/null \
    | awk -F'\t' -v s="$1" '$2 == s {print $1; exit}'
}

stage_e1() {
  step "E1 managed identity and federated credential"
  az identity create $(S) -g "$RG" -n "$ID_NAME" -l "$LOC" --tags $TAGS_CLI -o none
  CLIENT_ID="$(az identity show $(S) -g "$RG" -n "$ID_NAME" --query clientId -o tsv)"
  PRINCIPAL_ID="$(az identity show $(S) -g "$RG" -n "$ID_NAME" --query principalId -o tsv)"
  add_fic
}

add_fic() {  # the federated credential for $REPO and $ENVN on identity $ID_NAME
  local subject; subject="$(oidc_subject)" || die "could not read the OIDC subject for $REPO (gh signed in?)"
  say "   subject: $subject"
  # One credential per repo and environment: several product repos can share the identity, and a
  # second repo must not overwrite the first one's credential (names allow letters, digits, - and _).
  # A credential that already has this subject keeps its name (an install from before the hashed
  # names): a second credential with the same issuer and subject is not created next to it.
  local fic; fic="$(fic_for_subject "$subject")"; fic="${fic:-$(fic_name "$REPO" "$ENVN")}"
  say "   credential: $fic"
  az identity federated-credential create $(S) -g "$RG" --identity-name "$ID_NAME" --name "$fic" \
    --issuer https://token.actions.githubusercontent.com --subject "$subject" --audiences api://AzureADTokenExchange -o none
}

# ------------------------------------------------------------------------------------- GitHub environment
# The federated credential trusts every job that names environment $ENVN. Until that environment is
# limited to the default branch, any branch (anyone with write access) can get the Azure token and
# write rows: check rows that keep the missed-run rules quiet, or a page alert. So the limit is
# checked BEFORE any identity or credential is created (env_guard): a new environment is created
# limited to the default branch; an existing one with no limit, or one that allows more than the
# default branch, stops setup and is never changed here (repo-baseline manages its settings).
env_check() {  # read only: sets ENV_BRANCH and ENV_STATE (ok, new, empty, "refused: ..." or "unreadable: ...")
  local mode pol
  ENV_STATE=""
  ENV_BRANCH="$(gh api "repos/$REPO" -q .default_branch 2>/dev/null || true)"
  if [ -z "$ENV_BRANCH" ]; then ENV_STATE="unreadable: the default branch of $REPO could not be read (gh signed in as a repo admin?)"; return 0; fi
  if ! mode="$(gh api "repos/$REPO/environments/$ENVN" \
      -q '(.deployment_branch_policy // {}) | "\(.protected_branches // false) \(.custom_branch_policies // false)"' 2>&1)"; then
    case "$mode" in *"HTTP 404"*) ENV_STATE=new ;; *) ENV_STATE="unreadable: the environment could not be read" ;; esac
    return 0
  fi
  case "$mode" in
    "false true") ;;
    "true false") ENV_STATE="refused: it allows every protected branch, not only $ENV_BRANCH"; return 0 ;;
    *) ENV_STATE="refused: it has no deployment branch limit, so any branch can use it"; return 0 ;;
  esac
  if ! pol="$(gh api "repos/$REPO/environments/$ENVN/deployment-branch-policies?per_page=100" \
      -q '.branch_policies[] | "\(.type // "branch"):\(.name)"' 2>/dev/null)"; then
    ENV_STATE="unreadable: its deployment branch policies could not be read"; return 0
  fi
  if [ -z "$pol" ]; then ENV_STATE=empty
  elif [ "$pol" = "branch:$ENV_BRANCH" ]; then ENV_STATE=ok
  else ENV_STATE="refused: it allows more than $ENV_BRANCH ($(printf '%s' "$pol" | tr '\n' ' ' | sed 's/ $//'))"; fi
}

env_text() {  # one line for the plan
  env_check
  case "$ENV_STATE" in
    ok) printf 'environment %s exists, limited to %s' "$ENVN" "$ENV_BRANCH" ;;
    new) printf 'environment %s is created first, limited to %s' "$ENVN" "$ENV_BRANCH" ;;
    empty) printf 'environment %s exists with selected branches and none listed: %s is added first' "$ENVN" "$ENV_BRANCH" ;;
    *) printf 'REFUSED: environment %s: %s (setup stops before creating any credential)' "$ENVN" "${ENV_STATE#*: }" ;;
  esac
}

env_guard() {  # before any identity or federated credential: the environment is limited to the default branch, or setup stops
  step "GitHub environment $ENVN on $REPO (checked before any credential is created)"
  env_check
  case "$ENV_STATE" in
    new)
      printf '{"deployment_branch_policy":{"protected_branches":false,"custom_branch_policies":true}}' \
        | gh api --method PUT "repos/$REPO/environments/$ENVN" --input - >/dev/null || die "could not create environment $ENVN on $REPO"
      gh api --method POST "repos/$REPO/environments/$ENVN/deployment-branch-policies" -f name="$ENV_BRANCH" -f type=branch >/dev/null \
        || die "could not limit environment $ENVN on $REPO to $ENV_BRANCH"
      say "   environment created, limited to $ENV_BRANCH" ;;
    empty)
      gh api --method POST "repos/$REPO/environments/$ENVN/deployment-branch-policies" -f name="$ENV_BRANCH" -f type=branch >/dev/null \
        || die "could not limit environment $ENVN on $REPO to $ENV_BRANCH"
      say "   deployment branch policy: $ENV_BRANCH" ;;
    ok) say "   limited to $ENV_BRANCH" ;;
  esac
  [ "$ENV_STATE" = ok ] || env_check
  if [ "$ENV_STATE" != ok ]; then
    die "refused: GitHub environment $ENVN on $REPO: ${ENV_STATE#*: }. Nothing was created in Azure. The federated
credential trusts every job that names $ENVN, so it must be limited to $ENV_BRANCH first. Fix: repo Settings >
Environments > $ENVN > Deployment branches and tags: Selected branches and tags, with $ENV_BRANCH only (or run
repo-baseline apply, harness/docs/SETUP-GUIDE.md 1.3), then run setup.sh again."
  fi
}

# ------------------------------------------------------------------------------------- repo variables
# 4.0.0 (TODO row 40, decision D9): the harness's GitHub variables all carry harness names
# (HARNESS_AZURE_CLIENT_ID, HARNESS_AZURE_TENANT_ID, HARNESS_AZURE_SUBSCRIPTION_ID and
# AZURE_MONITOR_DCR_*), so they no longer meet a repo's own AZURE_CLIENT_ID, AZURE_TENANT_ID or
# AZURE_SUBSCRIPTION_ID (the usual names for azure/login), which setup never reads, writes or deletes.
# Each variable is read before anything is written (UNREADABLE stops setup); another value is shown
# as changed and replaced. Teardown deletes a variable only when it still holds this install's value.
HARNESS_VARS="HARNESS_AZURE_CLIENT_ID HARNESS_AZURE_TENANT_ID HARNESS_AZURE_SUBSCRIPTION_ID AZURE_MONITOR_DCR_ENDPOINT AZURE_MONITOR_DCR_ID"
var_get() {  # var_get OWNER/REPO NAME: prints the value; status 0 set, 3 not set, 1 could not be read
  local out
  if out="$(gh variable get "$2" --repo "$1" 2>&1)"; then printf '%s' "$out"; return 0; fi
  case "$out" in *"was not found"*) return 3 ;; esac
  return 1
}
var_mask() { local v="$1"; [ "${#v}" -le 8 ] && printf '****' || printf '%s****' "${v:0:4}"; }
install_values() {  # this install's values, read only: VAL_<NAME>; empty when not known yet (a new install)
  VAL_HARNESS_AZURE_CLIENT_ID="${CLIENT_ID:-$(az identity show $(S) -g "$RG" -n "$ID_NAME" --query clientId -o tsv 2>/dev/null || true)}"
  VAL_HARNESS_AZURE_TENANT_ID="$(get TENANT_ID)"; VAL_HARNESS_AZURE_SUBSCRIPTION_ID="$SUB"
  VAL_AZURE_MONITOR_DCR_ENDPOINT="${DCR_ENDPOINT:-$(az deployment group show $(S) -g "$RG" -n "$CORE_DEPLOYMENT" --query properties.outputs.dcrEndpoint.value -o tsv 2>/dev/null || true)}"
  VAL_AZURE_MONITOR_DCR_ID="${DCR_IMMUTABLE_ID:-$(az deployment group show $(S) -g "$RG" -n "$CORE_DEPLOYMENT" --query properties.outputs.dcrImmutableId.value -o tsv 2>/dev/null || true)}"
}
vars_check() {  # vars_check OWNER/REPO: VAR_TEXT (one line for the plan) and VAR_PROBLEMS (unreadable ones)
  local v cur rc want state
  VAR_TEXT=""; VAR_PROBLEMS=""
  install_values
  for v in $HARNESS_VARS; do
    rc=0; cur="$(var_get "$1" "$v")" || rc=$?
    eval "want=\${VAL_$v:-}"
    if [ "$rc" = 3 ]; then state=new
    elif [ "$rc" != 0 ]; then state="UNREADABLE"
      VAR_PROBLEMS="$VAR_PROBLEMS
   $v on $1 could not be read (gh signed in as a repo admin?): setup does not write a variable it cannot see."
    elif [ -n "$want" ] && [ "$cur" = "$want" ]; then state=unchanged
    else state="changed from $(var_mask "$cur")"; fi
    VAR_TEXT="$VAR_TEXT $v ($state),"
  done
  VAR_TEXT="${VAR_TEXT%,}"; VAR_TEXT="${VAR_TEXT# }"
}

stage_e2() {
  step "E2 GitHub variables on $REPO (environment $ENVN was checked before E1)"
  # Read again just before writing: nothing is overwritten that the plan did not show.
  vars_check "$REPO"
  [ -z "$VAR_PROBLEMS" ] || die "refused: GitHub variables on $REPO:$VAR_PROBLEMS"

  gh variable set HARNESS_AZURE_CLIENT_ID --repo "$REPO" --body "$CLIENT_ID"
  gh variable set HARNESS_AZURE_TENANT_ID --repo "$REPO" --body "$(get TENANT_ID)"
  gh variable set HARNESS_AZURE_SUBSCRIPTION_ID --repo "$REPO" --body "$SUB"
  gh variable set AZURE_MONITOR_DCR_ENDPOINT --repo "$REPO" --body "$DCR_ENDPOINT"
  gh variable set AZURE_MONITOR_DCR_ID --repo "$REPO" --body "$DCR_IMMUTABLE_ID"
  say "   variables set: HARNESS_AZURE_CLIENT_ID=$CLIENT_ID AZURE_MONITOR_DCR_ID=$DCR_IMMUTABLE_ID"
  set_schema_var "$REPO"
}

# ------------------------------------------------------------------------------------- schema level
# HARNESS_AZURE_SCHEMA tells the workflows which HarnessResults_CL columns and RecordTypes this
# install's DCR accepts (the ingestion API drops fields the stream does not declare). It is set
# only from the deployed template's output, after the core deployment deployed successfully, so a repo
# never sends 3.2.0 rows to a 3.1.x table.
# 4.0.0: schema 4 adds the self-improvement columns (collect.SI_SCHEMA).
SCHEMA_TARGET=4
deployed_schema() {  # schemaVersion output of the core deployment; 1 for a template from before 3.2.0
  local v; v="$(az deployment group show $(S) -g "$RG" -n "$CORE_DEPLOYMENT" --query properties.outputs.schemaVersion.value -o tsv 2>/dev/null || true)"
  case "$v" in ''|*[!0-9]*) echo 1 ;; *) echo "$v" ;; esac
}
set_schema_var() {  # set_schema_var OWNER/REPO: only when the deployed schema is SCHEMA_TARGET (4.0.0: 4) or more
  if [ "${SCHEMA_LEVEL:-1}" -ge "$SCHEMA_TARGET" ]; then
    if gh variable set HARNESS_AZURE_SCHEMA --repo "$1" --body "$SCHEMA_LEVEL"; then say "   HARNESS_AZURE_SCHEMA=$SCHEMA_LEVEL on $1"
    else say "   WARNING: could not set HARNESS_AZURE_SCHEMA on $1 (repo admin needed); set it by hand to $SCHEMA_LEVEL"; fi
  else
    say "   HARNESS_AZURE_SCHEMA not set on $1: the core deployment is at schema ${SCHEMA_LEVEL:-1} (redeploy harness/azure/core/results.bicep first)"
  fi
}
# Repos connected to this install: one federated credential per repo and environment on the
# identity. The subject names the repo (repo:OWNER/REPO:... or the immutable
# repo:OWNER@id/REPO@id:...); a custom subject that names no repo is skipped with a note.
connected_repos() {
  az identity federated-credential list $(S) -g "$RG" --identity-name "$ID_NAME" --query "[].subject" -o tsv 2>/dev/null \
    | sed -nE 's#^repo:([A-Za-z0-9_.-]+)(@[0-9]+)?/([A-Za-z0-9_.-]+)(@[0-9]+)?:.*#\1/\3#p' | sort -u
}
expected_repos() {  # GITHUB_REPO and every repo with a credential on the identity, one per line (missed-run rules)
  { printf '%s\n' "$REPO"; connected_repos; } | awk 'NF && !seen[tolower($0)]++'
}
# 3.4.0 round 4 S1: the harness repo runs its own repo watch once a day (.github/workflows/repo-watch.yml),
# so its watch-missed limit is 30 hours, not 10. The daily list is DAILY_WATCH_REPOS plus ESTATE_REPO (the
# harness repo by definition) plus GITHUB_REPO when it is a harness repo (it holds harness/VERSION; read
# only, once per run; any error means "not a harness repo"). github-alerts and github-dashboards use it.
is_harness_repo() {  # is_harness_repo OWNER/REPO: 0 when the repo holds harness/VERSION on its default branch
  gh api "repos/$1/contents/harness/VERSION" --silent </dev/null >/dev/null 2>&1
}
daily_watch_repos() {  # the repos whose watch runs once a day, comma separated (no duplicates, any case)
  if [ -z "${DAILY_WATCH_CACHE+x}" ]; then
    local own=""
    if [ -n "${REPO:-}" ] && is_harness_repo "$REPO"; then own="$REPO"; fi
    DAILY_WATCH_CACHE="$({ printf '%s\n' "$(get DAILY_WATCH_REPOS)" | tr ',' '\n'; estate_repo; printf '\n%s\n' "$own"; } \
      | awk 'NF && !seen[tolower($0)]++' | paste -sd, -)"
  fi
  printf '%s' "$DAILY_WATCH_CACHE"
}
other_repos_text() {
  local r out=""
  for r in $(connected_repos); do [ "$(lc "$r")" = "$(lc "$REPO")" ] || out="$out $r"; done
  printf '%s' "${out:- none found}" | sed 's/^ //'
}
set_schema_other_repos() {  # every other repo with a credential on the identity
  local r
  for r in $(connected_repos); do [ "$(lc "$r")" = "$(lc "$REPO")" ] || set_schema_var "$r"; done
}


# ------------------------------------------------------------------------------------- 3.4.0 shared values
# Cross-step values (contract): the core step's deployment (CORE_DEPLOYMENT, from setup-questions.json)
# carries the outputs dcrEndpoint, dcrImmutableId, dcrResourceId, schemaVersion; read them here.
CORE_DEPLOYMENT="${SDEPLOY_core:-harness-core}"
results_outputs() {  # DCR_ENDPOINT, DCR_IMMUTABLE_ID, DCR_RESOURCE_ID of the core deployment, or empty (moved from 3.3.1)
  DCR_ENDPOINT="$(az deployment group show $(S) -g "$RG" -n "$CORE_DEPLOYMENT" --query properties.outputs.dcrEndpoint.value -o tsv 2>/dev/null || true)"
  DCR_IMMUTABLE_ID="$(az deployment group show $(S) -g "$RG" -n "$CORE_DEPLOYMENT" --query properties.outputs.dcrImmutableId.value -o tsv 2>/dev/null || true)"
  DCR_RESOURCE_ID="$(az deployment group show $(S) -g "$RG" -n "$CORE_DEPLOYMENT" --query properties.outputs.dcrResourceId.value -o tsv 2>/dev/null || true)"
}
default_github_repo() {  # default_from of GITHUB_REPO: the repo gh sees in this folder
  gh repo view --json nameWithOwner -q .nameWithOwner 2>/dev/null || true
}
default_estate_repo() {  # default_from of ESTATE_REPO: offered from this clone's repo only when a person is asked
  [ "${NOASK:-0}" = 1 ] || default_github_repo   # --yes: never a silent guess (round 2 B1); setup.env names it or it stays empty
}

# ------------------------------------------------------------------------------------- 4.0.0 self-improvement
# Read only, except si_switch_set. Names of secrets are listed, never a value (GitHub never returns one).
SI_SWITCH_VAR=HARNESS_SELF_IMPROVE
SI_ENVIRONMENT=harness-self-improve
si_file_get() {  # si_file_get OWNER/REPO PATH DEST: the default branch's copy. 0 written, 3 not there, 1 could not read
  local out rc=0
  out="$(gh api -H "Accept: application/vnd.github.raw" "repos/$1/contents/$2" 2>&1)" || rc=$?
  if [ "$rc" = 0 ]; then mkdir -p "$(dirname "$3")"; printf '%s\n' "$out" > "$3"; return 0; fi
  case "$out" in *"HTTP 404"*|*"Not Found"*) return 3 ;; esac
  return 1
}
si_names() {  # si_names API-PATH JQ-ARRAY: one name per line (secrets or variables); 3 not there (404), 1 could not be read
  local out rc=0
  out="$(gh api "$1?per_page=100" -q ".$2[].name" 2>&1)" || rc=$?
  if [ "$rc" = 0 ]; then [ -z "$out" ] || printf '%s\n' "$out"; return 0; fi
  case "$out" in *"HTTP 404"*|*"Not Found"*) return 3 ;; esac
  return 1
}
si_switch_get() {  # si_switch_get OWNER/REPO: the variable's value; 0 set, 3 not set, 1 could not be read
  var_get "$1" "$SI_SWITCH_VAR"
}
si_switch_set() {  # si_switch_set OWNER/REPO on|off
  gh variable set "$SI_SWITCH_VAR" --repo "$1" --body "$2" >/dev/null
}
si_collect() {  # si_collect OWNER/REPO DIR: what selfimprove_setup.py report reads (names only, never a value)
  local r="$1" d="$2" rc v
  mkdir -p "$d"
  for f in self-improve.yml self-improve-ignores.yml updates.yml app.yml; do
    rc=0; si_file_get "$r" ".harness/$f" "$d/$f" || rc=$?
    [ "$rc" != 1 ] || : > "$d/$f.unreadable"
  done
  for f in .github/workflows/copilot-setup-steps.yml .github/agents/harness-self-improve.agent.md; do
    si_file_get "$r" "$f" "$d/copilot/$f" || true
  done
  gh api "repos/$r" -q .owner.type > "$d/owner-type" 2>/dev/null || rm -f "$d/owner-type"
  rc=0; v="$(si_switch_get "$r")" || rc=$?
  case "$rc" in 0) printf '%s\n' "$v" > "$d/switch" ;; 3) ;; *) : > "$d/switch.unreadable" ;; esac
  rc=0; si_names "repos/$r/environments/$SI_ENVIRONMENT/secrets" secrets > "$d/env-secrets" || rc=$?
  case "$rc" in 0) ;; 3) : > "$d/env.missing" ;; *) : > "$d/env.unreadable" ;; esac
  si_names "repos/$r/environments/$SI_ENVIRONMENT/variables" variables > "$d/env-variables" || true
  si_names "repos/$r/actions/secrets" secrets > "$d/repo-secrets" || true
  si_names "repos/$r/actions/variables" variables > "$d/repo-variables" || true
  # FX-R1a SETUP-4: the environment's deployment branch limit (env_check: ok, new, empty, refused: ..., unreadable: ...).
  if [ ! -f "$d/env.missing" ]; then
    ( REPO="$r"; ENVN="$SI_ENVIRONMENT"; env_check; printf '%s\n' "$ENV_STATE" ) > "$d/env-branch-state" 2>/dev/null || true
  fi
  # FX-R1a SETUP-1: the one variable whose value (a date, never a secret) doctor needs; not readable: no file.
  rc=0; v="$(var_get "$r" HARNESS_SI_CLAUDE_OAUTH_TOKEN_CREATED)" || rc=$?
  if [ "$rc" = 0 ]; then printf '%s\n' "$v" > "$d/var-HARNESS_SI_CLAUDE_OAUTH_TOKEN_CREATED"; fi
}
