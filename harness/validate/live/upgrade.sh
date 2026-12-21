#!/usr/bin/env bash
# T6 upgrade path and fresh install (harness/docs/TESTING.md), on test repos only.
#
#   harness/validate/live/upgrade.sh upgrade --repo OWNER/TEST-APP --to X.Y.Z --sha RELEASE-SHA
#        [--azure-config FILE] [--dry-run | --read-only | --execute]
#     Follows "Upgrading from ..." in harness/CHANGELOG.md for the release: plan the ruleset,
#     open the upgrade pull request (callers from the templates, pinned to RELEASE-SHA), apply the
#     ruleset, the Azure upgrade (3.4.0: `setup.sh migrate` once when the install's resources carry no
#     harness-part tag, then `setup.sh upgrade`), then the smoke checks (T3 D01, D02, D11; T4 --read-only).
#   harness/validate/live/upgrade.sh fresh --repo OWNER/NEW-TEST-REPO --to X.Y.Z --sha RELEASE-SHA
#        --azure-config FILE [--dry-run | --read-only | --execute]
#     A first install into an empty test repo and a new resource group, from SETUP-GUIDE only;
#     then the same smoke checks; then teardown (Azure by setup.sh teardown all; the repo is
#     deleted by the owner, by hand). Azure: setup.sh plan all, then setup.sh all.
# --execute asks the owner before every push, pull request, ruleset apply, Azure change and delete.
# Every Azure run writes resources W-4 watches: it pages the on-call owner once (said in each step).
# Needs: gh, git, python3.12 with harness/requirements.txt (PYTHON), az for the Azure steps.
set -uo pipefail
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(cd "$HERE/../../.." && pwd)
. "$HERE/common.sh"
parse_mode "$@"; set -- "${ARGS[@]+"${ARGS[@]}"}"
KIND=${1:-}; shift || true
REPO=""; TO=""; SHA=""; AZ=""
while [ $# -gt 0 ]; do
  case "$1" in
    --repo) REPO=$2; shift ;;
    --to) TO=$2; shift ;;
    --sha) SHA=$2; shift ;;
    --azure-config) AZ=$2; shift ;;
    -h|--help) sed -n '2,17p' "$0"; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
  shift
done
case "$KIND" in upgrade|fresh) ;; *) echo "first argument: upgrade or fresh" >&2; exit 2 ;; esac
[ -n "$REPO" ] && [ -n "$TO" ] && [[ "$SHA" =~ ^[0-9a-f]{40}$ ]] || { echo "--repo, --to and --sha (40 hex) are required" >&2; exit 2; }
need gh git
PY=${PYTHON:-python3}
# OWNER/REPO of the harness, from this clone's origin URL (https or ssh form)
HREPO=$(git -C "$ROOT" remote get-url origin 2>/dev/null | sed -E 's#^.*github\.com[:/]##; s#\.git$##')
WORK=$(mktemp -d "${TMPDIR:-/tmp}/harness-upgrade.XXXXXX"); CLONE=$WORK/app
BR="harness/upgrade-$TO"
SETUP="$ROOT/harness/azure/setup.sh"
rb() { "$PY" "$ROOT/harness/github/repo-baseline/repo-baseline" --config "$CLONE/.harness/baseline.toml" "$@"; }

section "T6 $KIND to $TO on $REPO ($MODE)"
if [ "$MODE" = dry-run ]; then log "WOULD clone $REPO into $CLONE"; else
  gh repo clone "$REPO" "$CLONE" -- -q || { result FAIL "clone $REPO"; finish T6; exit 1; }
fi

if [ "$KIND" = fresh ]; then
  section "F1 the test repo is new and empty of harness files"
  [ "$MODE" = dry-run ] || { [ -d "$CLONE/.harness" ] && { result FAIL "F1 $REPO already has .harness/: not a fresh install"; finish T6; exit 1; } || result PASS "F1 no .harness/ yet"; }
  manual "F2: follow harness/docs/SETUP-GUIDE.md part 1 by hand on $REPO (callers, settings, repo-baseline init, apply); write down every step that was unclear (TO-TEST 4)"
  if [ -n "$AZ" ]; then
    ro "$SETUP" plan all --config "$AZ"
    rw "Azure install (setup.sh all) into the resource group of $AZ; pages the on-call owner once through W-4" "$SETUP" all --config "$AZ" --yes
  else
    log "F3 Azure: no --azure-config; part 2 of SETUP-GUIDE not tested"
  fi
else
  section "U1 version before"
  [ "$MODE" = dry-run ] && log "WOULD READ the # vX.Y.Z pin comment of the callers" \
    || log "callers pinned to: $(grep -ho '# v[0-9.]*' "$CLONE"/.github/workflows/*.yml | sort | uniq -c | tr -s ' \n' ' ')"
  section "U2 ruleset plan with the new tool (read-only)"
  if [ "$MODE" = dry-run ]; then log "WOULD RUN (read-only): repo-baseline verify and plan --repo $REPO"; else
    ro rb verify --repo "$REPO" > "$LOG.verify-before" 2>&1; log "verify before: $(grep -m1 '^STATUS=' "$LOG.verify-before")"
    ro rb plan --repo "$REPO" > "$LOG.plan" 2>&1 && result PASS "U2 plan has no floor error" || result FAIL "U2 plan: $(grep -im3 'error\|floor' "$LOG.plan" | tr '\n' ' ')"
  fi
  manual "U3: read 'Upgrading from' in harness/CHANGELOG.md for $TO; make the code and settings changes it lists on $BR (step 4 of the 3.3.0 notes, for example)"
  section "U4 upgrade pull request: callers from the templates, pinned to $SHA # v$TO"
  if [ "$MODE" = execute ]; then
    git -C "$CLONE" switch -q -c "$BR" 2>/dev/null || git -C "$CLONE" switch -q "$BR"
    for f in "$ROOT"/harness/templates/caller/*.yml; do
      n=$(basename "$f"); [ -f "$CLONE/.github/workflows/$n" ] || [ "$n" = full-scan.yml ] || continue
      sed -e "s#OWNER/dotnet-security-harness#$HREPO#g" -e "s#CHANGE-ME-40-char-commit-sha \# vX.Y.Z#$SHA \# v$TO#g" \
          -e "s#CHANGE-ME-40-char-commit-sha#$SHA#g" "$f" > "$CLONE/.github/workflows/$n"
    done
    git -C "$CLONE" add -A && git -C "$CLONE" commit -qm "Upgrade the security harness to v$TO" || log "nothing to commit on $BR"
    rw "push the upgrade branch" git -C "$CLONE" push -q -u origin "$BR"
    rw "open the upgrade pull request" gh pr create -R "$REPO" --base main --head "$BR" --title "Upgrade the security harness to v$TO" \
       --body "Upgrade by the steps in harness/CHANGELOG.md for v$TO (T6 of harness/docs/TESTING.md)."
  else
    log "WOULD copy harness/templates/caller/*.yml into .github/workflows/, pin $SHA # v$TO, commit on $BR, push, open the pull request (owner confirms)"
  fi
  manual "U5: the upgrade pull request reports 'Final verdict' green and the comment is clean; merge it (owner)"
  rw "apply the ruleset with the new tool (after reading the plan diff)" rb plan --repo "$REPO" --apply --yes
  if [ "$MODE" = dry-run ]; then log "WOULD RUN (read-only): repo-baseline verify (expect PASS)"; else
    ro rb verify --repo "$REPO" > "$LOG.verify-after" 2>&1
    grep -q '^STATUS=PASS' "$LOG.verify-after" && result PASS "U6 verify after apply PASS" || result FAIL "U6 verify after: $(grep -m1 '^STATUS=' "$LOG.verify-after")"
  fi
  if [ -z "$AZ" ]; then
    log "U7 Azure: no --azure-config; the Azure upgrade not run"
  else
    # 3.4.0: an install from before 3.4.0 (no harness-part tag on its resources) is migrated once first;
    # every step refuses until then. migrate and upgrade redeploy with the tags inside Bicep (group V).
    AZRG=$(sed -n "s/^RESOURCE_GROUP=//p" "$AZ" | tr -d "\"'")
    AZSUB=$(sed -n "s/^SUBSCRIPTION_ID=//p" "$AZ" | tr -d "\"'")
    if [ "$MODE" = dry-run ]; then
      log "WOULD RUN (read-only): az resource list -g $AZRG (any resource with harness-install and no harness-part: migrate first)"
      NEED_MIGRATE=unknown
    elif az resource list ${AZSUB:+--subscription "$AZSUB"} -g "$AZRG" -o json 2>/dev/null | python3 -c '
import json, sys
rs = json.load(sys.stdin)
sys.exit(0 if any("harness-install" in (r.get("tags") or {}) and "harness-part" not in (r.get("tags") or {}) for r in rs) else 1)'; then
      NEED_MIGRATE=yes
    else
      NEED_MIGRATE=no
    fi
    log "U7 Azure: migrate needed: $NEED_MIGRATE"
    if [ "$NEED_MIGRATE" != no ]; then
      ro "$SETUP" plan migrate --config "$AZ"
      rw "migrate the Azure install of $AZ to 3.4.0 parts (redeploys with tags; pages the on-call owner once through W-4)" \
         "$SETUP" migrate --config "$AZ" --yes
    fi
    ro "$SETUP" plan upgrade --config "$AZ"
    rw "upgrade the Azure install of $AZ (github-alerts, github-dashboards; core or notify when their revision rose; pages the on-call owner once through W-4)" \
       "$SETUP" upgrade --config "$AZ" --yes
  fi
fi

section "S smoke checks after the $KIND"
log "Run: harness/validate/live/drills.sh --repo $REPO --only D01,D02,D11 --execute"
log "Run: harness/validate/live/azure.sh --subscription <sub> --resource-group <rg> --workspace <law> --read-only"
manual "S: dispatch repo-nightly and repo-watch on $REPO; both green (first repo watch red once by design, first GH-ACCESS BASELINE), rows in Azure"

if [ "$KIND" = fresh ]; then
  section "Teardown of the fresh install"
  [ -n "$AZ" ] && rw "tear down the fresh install's Azure resources (setup.sh teardown all)" "$SETUP" teardown all --config "$AZ" --yes \
       --confirm-group "$(sed -n "s/^RESOURCE_GROUP=//p" "$AZ" | tr -d "\"'")"
  manual "Teardown: the owner deletes the throwaway repo $REPO by hand (Settings, Delete), after checking its name twice"
fi
finish "T6 $KIND to $TO on $REPO"
