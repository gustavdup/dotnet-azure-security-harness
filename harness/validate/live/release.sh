#!/usr/bin/env bash
# T5 release checks (harness/docs/TESTING.md): the two-step release of harness/README.md
# "Releasing the harness", with a check after each step.
#
# usage: harness/validate/live/release.sh --repo OWNER/HARNESS --version X.Y.Z [--sha MAIN-SHA]
#            [--suite-summary FILE] [--dry-run | --read-only | --execute]
#   --read-only runs R0 to R2 (local files, preflight, nothing changes) and R6 when the tag exists.
#   --execute also starts the release workflow runs (the owner confirms each; a reviewer of the
#   harness-release environment approves each on GitHub) and waits for the owner's tag (R4).
# Needs: gh (signed in), git, python3.12 with harness/requirements.txt (PYTHON), a clone of the
# harness with main's history and tags (this tree).
set -uo pipefail
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(cd "$HERE/../../.." && pwd)
. "$HERE/common.sh"
parse_mode "$@"; set -- "${ARGS[@]+"${ARGS[@]}"}"
REPO=""; VERSION=""; SHA=""; SUITE=""
while [ $# -gt 0 ]; do
  case "$1" in
    --repo) REPO=$2; shift ;;
    --version) VERSION=$2; shift ;;
    --sha) SHA=$2; shift ;;
    --suite-summary) SUITE=$2; shift ;;
    -h|--help) sed -n '2,12p' "$0"; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
  shift
done
[ -n "$REPO" ] && [ -n "$VERSION" ] || { echo "--repo and --version are required" >&2; exit 2; }
need gh git
PY=${PYTHON:-python3}
SHA=${SHA:-$(git -C "$ROOT" rev-parse origin/main 2>/dev/null)}
rc() { (cd "$ROOT" && PYTHONPATH="$ROOT/harness/lib" "$PY" -P -m harnesslib.releasecheck "$@"); }

section "T5 release $VERSION of $REPO from main $SHA ($MODE)"

section "R0 the offline tiers passed on this commit (T1, T2 in full, T7)"
if [ -n "$SUITE" ] && [ -f "$SUITE" ]; then
  if grep -q "^Overall: PASS" "$SUITE" && ! grep -q "QUICK run" "$SUITE" && grep -q "$(git -C "$ROOT" rev-parse --short "$SHA")" "$SUITE"; then
    result PASS "R0 release-suite.sh passed in full on $SHA"
  else result FAIL "R0 $SUITE is not a full pass on $SHA"; fi
else
  manual "R0: run harness/validate/release-suite.sh (no --quick) on $SHA and keep its summary.txt (pass it with --suite-summary)"
fi

section "R1 VERSION and CHANGELOG"
if [ "$MODE" = dry-run ]; then log "WOULD CHECK harness/VERSION and harness/CHANGELOG.md at $SHA say $VERSION"; else
  v=$(git -C "$ROOT" show "$SHA:harness/VERSION" | tr -d '[:space:]')
  [ "$v" = "$VERSION" ] && result PASS "R1 VERSION $v" || result FAIL "R1 VERSION is $v, not $VERSION"
  if grep -q "^## .*$VERSION" <<< "$(git -C "$ROOT" show "$SHA:harness/CHANGELOG.md")"; then result PASS "R1 CHANGELOG has $VERSION"
  else result FAIL "R1 CHANGELOG has no $VERSION entry"; fi
fi

section "R2 preflight (what the build step checks first; read-only)"
ro rc preflight --version "$VERSION" --sha "$SHA" --repo "$REPO" --git "$ROOT" && { [ "$MODE" = dry-run ] || result PASS "R2 preflight"; } \
  || result FAIL "R2 preflight (a FAIL row above names the cause)"

section "R3 build: image, SBOM, provenance and SBOM attestations"
rw "start the release build run (the harness-release environment asks a reviewer to approve)" \
   gh workflow run release.yml -R "$REPO" --ref main -f version="$VERSION" -f step=build
manual "R3: approve the run in the harness-release environment; when it is green, note the image digest from its summary"

section "R4 tag (the repo admin, by hand: harness/README.md step 3)"
log "The admin runs, from a clone:"
log "  git fetch origin && git switch --detach $SHA"
log "  harness/bin/pin-image.sh ghcr.io/$REPO:$VERSION@sha256:<digest from R3>"
log "  git commit -am \"Release v$VERSION: pin the harness image\" && git tag -a v$VERSION -m v$VERSION"
log "  git push origin v$VERSION && git switch main"
manual "R4: the v$VERSION tag is pushed (only the tag; no release branch)"

section "R5 publish"
rw "start the release publish run (verify on the tag, then the GitHub release)" \
   gh workflow run release.yml -R "$REPO" --ref main -f version="$VERSION" -f step=publish
manual "R5: approve the run; the GitHub release v$VERSION exists with the image reference in its notes and the SBOM attached"

section "R6 verify, as anyone would before taking the release (read-only)"
if [ "$MODE" = dry-run ] || git -C "$ROOT" rev-parse -q --verify "refs/tags/v$VERSION" >/dev/null; then
  ro rc verify "v$VERSION" --repo "$REPO" --git "$ROOT" > "$LOG.verify" 2>&1; code=$?
  [ "$MODE" = dry-run ] || { cat "$LOG.verify"; [ "$code" = 0 ] && result PASS "R6 releasecheck verify v$VERSION" || result FAIL "R6 releasecheck verify v$VERSION (exit $code)"; }
  ref=$(sed -n 's/.*\(ghcr\.io\/[^ ]*@sha256:[0-9a-f]\{64\}\).*/\1/p' "$LOG.verify" | head -1)
  ro gh attestation verify "oci://${ref:-ghcr.io/$REPO:$VERSION@sha256:DIGEST}" --repo "$REPO" \
     --signer-workflow "$REPO/.github/workflows/release.yml" --source-ref refs/heads/main --deny-self-hosted-runners \
     && { [ "$MODE" = dry-run ] || result PASS "R6 gh attestation verify (provenance)"; } || result FAIL "R6 attestation"
else
  log "R6 waits for the tag v$VERSION (git fetch --tags, then run again with --read-only)"
fi

section "R7 the pin reaches the product repos"
manual "R7: on the test app, the Dependabot github-actions pull request moves every caller to the release SHA with # v$VERSION, and its gate passes (TO-TEST 13); then run T3 and T6 on it"
finish "T5 release $VERSION"
