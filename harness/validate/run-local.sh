#!/usr/bin/env bash
# Run the pr-gate checks locally with Docker, the same way the workflow does, against a repo
# folder that has the harness overlaid. Nothing is pushed or posted (no Teams, no Azure).
#
# usage: harness/validate/run-local.sh <repo dir> <out dir> [<base ref for the commit range>]
#   <repo dir>  a git checkout with .github/ and harness/ from the harness overlay. Its files are data:
#               the harness code, rules and scanner configs come from the tree this script is in
#               (HARNESS_HOME), never from <repo dir>, and Python never imports from it (3.3.0 fix A2).
#               No value read from it is evaluated as shell (3.3.0 final fix B-03).
#   <out dir>   results, reports and the verdict are written here (outside the repo). Its tools/
#               folder is emptied first, so a report from an earlier run is never read as this run's.
#   <base ref>  e.g. origin/main; default: the whole history of HEAD
#
# Needs: docker, python3.12 with harness/requirements.txt installed (--require-hashes).
# Set PYTHON to pick the interpreter, SKIP_DOTNET=1 to skip the build and tests.
# The scanner and dotnet flags are the gate's own (.github/workflows/pr-gate.yml); a test keeps them
# equal (harness/tests/test_final_B_run_local.py). Checks that only run on GitHub (PR-03 dependency
# review; HX-SELFTEST, HX-ACTIONLINT and HX-SHELLCHECK in the harness repo) have no local result.
set -uo pipefail

REPO=$(cd "$1" && pwd -P); OUT=$(mkdir -p "$2" && cd "$2" && pwd -P); BASE=${3:-}
HARNESS_HOME=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)
PY=${PYTHON:-python3.12}
DOTNET_IMAGE=mcr.microsoft.com/dotnet/sdk:10.0
TOOLS="$OUT/tools"

# PYTHONSAFEPATH: `python -m` does not put the working directory (the repo) on sys.path, so a
# harnesslib/ or json.py in the repo is never imported (the workflows' B1 rule).
export PYTHONPATH="$HARNESS_HOME/lib" PYTHONSAFEPATH=1 PYTHONNOUSERSITE=1 HARNESS_HOME HARNESS_REPO_ROOT="$REPO" \
  HARNESS_RESULTS_DIR="$OUT/results" HARNESS_FINDINGS_DIR="$OUT/findings"
# The repo's own settings (app.yml, rollout.yml, suppressions.yml, ...): .harness/, or the overlay's
# harness/config/. Harness-owned files (checks.yml, rules, pins) always come from HARNESS_HOME.
if [ -z "${HARNESS_SETTINGS_DIR:-}" ]; then
  if [ -d "$REPO/.harness" ]; then HARNESS_SETTINGS_DIR=.harness
  elif [ -d "$REPO/harness/config" ]; then HARNESS_SETTINGS_DIR=harness/config; fi
fi
[ -n "${HARNESS_SETTINGS_DIR:-}" ] && export HARNESS_SETTINGS_DIR

# NAME=value lines from harnesslib: only the names the pattern allows are set, as plain strings
# (never eval: a value from the repo's app.yml is data).
assign() {
  local line k v
  while IFS= read -r line; do
    k=${line%%=*}; v=${line#*=}
    [ "$k" != "$line" ] && [[ $k =~ $1 ]] && printf -v "$k" '%s' "$v"
  done
}
# Scanner images: the same pins as the workflows, from harness/images/<tool>/Dockerfile.
pins=$("$PY" -P -m harnesslib image-pins) || { echo "scanner image pins unreadable" >&2; exit 3; }
assign '^[A-Z][A-Z0-9_]*_IMAGE$' <<< "$pins"
rm -rf "$OUT/results" "$OUT/findings" "$TOOLS"; mkdir -p "$OUT/results" "$OUT/archive" "$TOOLS"
h() { (cd "$REPO" && "$PY" -P -m harnesslib "$@"); }
# Where the app lives: APP_ROOT, APP_SOLUTION (relative to APP_ROOT), APP_GLOBAL_JSON, APP_INFRA_DIR.
APP_ROOT=; APP_SOLUTION=; APP_GLOBAL_JSON=; APP_INFRA_DIR=
app=$(h app-env) || { echo "app.yml: configuration error" >&2; exit 3; }
assign '^(APP_ROOT|APP_SOLUTION|APP_GLOBAL_JSON|APP_INFRA_DIR)$' <<< "$app"
for v in GITLEAKS_IMAGE SEMGREP_IMAGE CHECKOV_IMAGE; do
  [ -n "${!v:-}" ] || { echo "image-pins printed no $v" >&2; exit 3; }
done

# The repo is the user's own checkout: whatever this script changes in it (the root .semgrepignore)
# is put back when the script ends.
semgrepignore=   # tracked | saved | absent, once this script has written its own
attrs_made=      # the empty .git/info/attributes Docker makes for a mount point, removed at the end
cleanup() {
  if [ -n "$attrs_made" ] && [ ! -s "$attrs_made" ]; then rm -f "$attrs_made"; fi
  case "$semgrepignore" in
    tracked) git -C "$REPO" checkout -q -- .semgrepignore ;;
    saved) cp -p "$TOOLS/semgrepignore.saved" "$REPO/.semgrepignore" ;;
    absent) rm -f "$REPO/.semgrepignore" ;;
  esac
}
trap cleanup EXIT

echo "== PR-04 gitleaks"
h start PR-04; h start PR-04-KEYS
range=${BASE:+$BASE..HEAD}; range=${range:-HEAD}
# Secrets are never excepted (the gate's flags): `gitleaks:allow` comments are ignored, the ignore file
# is read from an empty folder, and every .gitleaksignore in the checkout is hidden by an empty file
# mounted over it (the gate deletes them from its throwaway checkout; this one is the user's).
mkdir -p "$TOOLS/gitleaks-noignore"; : > "$TOOLS/gitleaks-empty"
# 4.0.0-beta.5 FR10-1/FR10-2, as the gate's scan-prep but nothing in the repo changes: a neutral
# attributes file is mounted over .git/info/attributes (no committed .gitattributes decides what git
# mode reads), the UTF-8 copies of UTF-16/32 files are mounted over them, and the range's UTF-16/32
# blobs get UTF-8 copies of their own (the encoded scan).
h scan-prep --dir "$REPO" --range "$range" --encoded-out "$TOOLS/encoded" --copies-out "$TOOLS/copies" \
  --attributes-out "$TOOLS/neutral-attributes" --manifest "$TOOLS/prep.json" || rm -f "$TOOLS/prep.json"
mkdir -p "$TOOLS/encoded" "$TOOLS/copies"
hide=(); over=(); gl_ok=1
gitdir=$(git -C "$REPO" rev-parse --absolute-git-dir)
case "$gitdir" in "$REPO"/.git)
    [ -e "$gitdir/info/attributes" ] || { mkdir -p "$gitdir/info"; : > "$gitdir/info/attributes"; attrs_made="$gitdir/info/attributes"; }
    over+=(--mount "type=bind,src=$TOOLS/neutral-attributes,dst=/MOUNT/.git/info/attributes,readonly") ;;
  *) echo "the git folder is not $REPO/.git: committed .gitattributes are not neutralised for git mode" >&2 ;; esac
while IFS= read -r -d '' f; do
  f=${f#./}
  case "$f" in *,*) echo "cannot mount the UTF-8 copy of $f (a comma in the path)" >&2; gl_ok=0 ;; esac
  over+=(--mount "type=bind,src=$TOOLS/copies/$f,dst=/MOUNT/$f,readonly")
done < <(cd "$TOOLS/copies" && find . -type f -print0)
while IFS= read -r -d '' f; do
  case "$f" in *,*) echo "cannot hide $f from gitleaks (a comma in the path)" >&2; gl_ok=0 ;; esac
  hide+=(--mount "type=bind,src=$TOOLS/gitleaks-empty,dst=/repo/${f#"$REPO"/},readonly")
done < <(find "$REPO" -name .gitleaksignore -not -path "$REPO/.git/*" -print0)
mounts() { local m; for m in ${over[@]+"${over[@]}"}; do printf '%s\0' "${m//\/MOUNT\//$1/}"; done; }
gl_over=(); while IFS= read -r -d '' m; do gl_over+=("$m"); done < <(mounts /repo)
noallow=(--ignore-gitleaks-allow --gitleaks-ignore-path /noignore)
gl() {
  docker run --rm -v "$REPO":/repo ${hide[@]+"${hide[@]}"} ${gl_over[@]+"${gl_over[@]}"} -v "$TOOLS/encoded":/encoded:ro -v "$HARNESS_HOME":/harness:ro -v "$TOOLS":/out \
    -v "$TOOLS/gitleaks-noignore":/noignore:ro "$GITLEAKS_IMAGE" "$@" >> "$TOOLS/gitleaks.log" 2>&1
}
if [ "$gl_ok" = 1 ]; then
  gl git /repo --config /harness/github/pr-gate/PR-04-gitleaks/gitleaks.toml --log-opts="$range" "${noallow[@]}" \
    --report-format json --report-path /out/git.json --redact --exit-code 0 --no-banner \
    || { echo "gitleaks (git mode) failed: $TOOLS/gitleaks.log" >&2; rm -f "$TOOLS/git.json"; }
  gl dir /repo --config /harness/github/pr-gate/PR-04-gitleaks/gitleaks.toml "${noallow[@]}" \
    --report-format json --report-path /out/dir.json --redact --exit-code 0 --no-banner \
    || { echo "gitleaks (dir mode) failed: $TOOLS/gitleaks.log" >&2; rm -f "$TOOLS/dir.json"; }
  gl dir /encoded --config /harness/github/pr-gate/PR-04-gitleaks/gitleaks.toml "${noallow[@]}" \
    --report-format json --report-path /out/encoded.json --redact --exit-code 0 --no-banner \
    || { echo "gitleaks (encoded copies) failed: $TOOLS/gitleaks.log" >&2; rm -f "$TOOLS/encoded.json"; }
fi
h parse-gitleaks --prep "$TOOLS/prep.json" --report "git=$TOOLS/git.json" --report "dir=$TOOLS/dir.json" --report "encoded=$TOOLS/encoded.json"
h keyfiles

echo "== PR-02, PR-02-HX, PR-05 semgrep"
h start PR-02; h start PR-02-HX; h start PR-05
extra=(); diff=()
if [ -n "$BASE" ]; then extra=(--baseline-commit "$(git -C "$REPO" rev-parse "$BASE")"); diff=(--diff-aware); fi
if h semgrep-rules; then
  # The product repo's own extra rules: <settings>/semgrep-rules/, when it exists.
  if [ -n "${HARNESS_SETTINGS_DIR:-}" ] && [ -d "$REPO/$HARNESS_SETTINGS_DIR/semgrep-rules" ]; then
    extra+=(--config "/src/$HARNESS_SETTINGS_DIR/semgrep-rules")
  fi
  excl=$(h semgrep-excludes) || exit 3
  if [ -n "$excl" ]; then extra+=("$excl"); fi
  # The harness's root .semgrepignore (no default ignore list), as in the gate (3.3.0 fix A2, I16).
  if git -C "$REPO" ls-files --error-unmatch .semgrepignore >/dev/null 2>&1; then semgrepignore=tracked
  elif [ -e "$REPO/.semgrepignore" ]; then cp -p "$REPO/.semgrepignore" "$TOOLS/semgrepignore.saved"; semgrepignore=saved
  else semgrepignore=absent; fi
  h semgrep-ignorefile --dir "$REPO" || exit 3
  sg_over=(); while IFS= read -r -d '' m; do sg_over+=("$m"); done < <(mounts /src)
  docker run --rm -v "$REPO":/src ${sg_over[@]+"${sg_over[@]}"} -v "$HARNESS_HOME":/harness:ro -v "$TOOLS":/out -w /src "$SEMGREP_IMAGE" sh -c \
    'git config --global --add safe.directory /src && semgrep scan --config p/csharp --config p/secrets \
     --config /harness/github/pr-gate/PR-02-semgrep/rules --config /harness/github/pr-gate/PR-05-abp-guard/rules --metrics=off --verbose --max-target-bytes 0 --json --output /out/semgrep.json --disable-nosem "$@" 2>/out/semgrep.log' \
    semgrep ${extra[@]+"${extra[@]}"} || { echo "semgrep failed: $TOOLS/semgrep.log" >&2; rm -f "$TOOLS/semgrep.json"; }
fi
h parse-semgrep --report "$TOOLS/semgrep.json" --prep "$TOOLS/prep.json" ${diff[@]+"${diff[@]}"} --baseline "$(h path baseline:semgrep)"

echo "== PR-07 checkov, PR-07-BASICAUTH"
h start PR-07; h start PR-07-BASICAUTH
scope=$(h iac-scope) || exit 3
if [ "$scope" != none ]; then
  CUSTOM=/harness/github/pr-gate/PR-07-checkov/custom-checks
  CANARY=/harness/github/pr-gate/PR-07-checkov/canary/public-blob.bicep
  if docker run --rm -v "$REPO":/repo -v "$HARNESS_HOME":/harness:ro -w /repo "$CHECKOV_IMAGE" -f "$CANARY" --framework bicep \
       --external-checks-dir "$CUSTOM" --compact --soft-fail -o json > "$TOOLS/checkov-canary.json" 2> "$TOOLS/checkov.log" \
     && h checkov-canary --report "$TOOLS/checkov-canary.json"; then
    docker run --rm -v "$REPO":/repo -v "$HARNESS_HOME":/harness:ro -w /repo "$CHECKOV_IMAGE" -d "$APP_INFRA_DIR" --framework bicep \
      --external-checks-dir "$CUSTOM" --compact --soft-fail -o json > "$TOOLS/checkov.json" 2>> "$TOOLS/checkov.log" \
      || { echo "checkov failed: $TOOLS/checkov.log" >&2; rm -f "$TOOLS/checkov.json"; }
  fi
  # No report (the canary or checkov failed): PR-07 records ERROR (report unreadable), never PASS.
  h parse-checkov --report "$TOOLS/checkov.json" --baseline "$(h path baseline:checkov)" --dir "$APP_INFRA_DIR"
fi
h bicep-guard

echo "== PR-09 currency, WF-01, WF-02, HX-SUPPRESS"
changed=(); base_ref=()
if [ -n "$BASE" ]; then
  base_ref=(--base-ref "$(git -C "$REPO" rev-parse "$BASE")")
  if grep -qxF -- "$APP_GLOBAL_JSON" <<< "$(git -C "$REPO" diff --name-only "$BASE...HEAD")"; then changed=(--changed); fi
fi
h currency --check PR-09 ${changed[@]+"${changed[@]}"}
h wf-guard ${base_ref[@]+"${base_ref[@]}"}
h suppression-audit

if [ "${SKIP_DOTNET:-0}" != "1" ]; then
  echo "== PR-01, PR-01-CA, PR-01-MED, PR-06 build and unit tests, PR-06-SEC security tests (Docker SDK image)"
  for c in PR-01 PR-01-CA PR-01-MED PR-06 PR-06-SEC; do h start "$c"; done
  # The props file names the analyser canaries by their path here, so the folder is mounted at the same
  # path inside the container (3.3.0 final fix B-03, R1-I3).
  h nuget-props --out "$TOOLS/harness-nuget-audit.props" || exit 3
  h test-projects --kind unit --from-root > "$TOOLS/unit-projects.txt"
  h test-projects --kind security --from-root > "$TOOLS/security-projects.txt"
  # dotnet runs inside APP_ROOT so the app's global.json applies. The flags are the gate's.
  docker run --rm -e CI=true -e DOTNET_NOLOGO=true -e DOTNET_CLI_TELEMETRY_OPTOUT=true -e SLN="$APP_SOLUTION" -e T="$TOOLS" \
    -v "$REPO":/src -v "$TOOLS":"$TOOLS" -v harness-nuget:/root/.nuget/packages -w "/src/$APP_ROOT" "$DOTNET_IMAGE" sh -c '
      P=-p:CustomAfterMicrosoftCommonProps="$T/harness-nuget-audit.props"
      dotnet restore "$SLN" -noAutoResponse "$P" \
        -p:NuGetAudit=true -p:NuGetAuditMode=all -p:NuGetAuditLevel=low -p:NoWarn= -p:WarningsNotAsErrors= > "$T/restore.log" 2>&1
      echo $? > "$T/restore.exit"
      dotnet list "$SLN" package --vulnerable --include-transitive --format json > "$T/vulnerable.json" 2> "$T/vulnerable.err"
      dotnet build "$SLN" -c Release -noAutoResponse "$P" \
        -p:NuGetAudit=false -p:EnableNETAnalyzers=true -p:RunAnalyzers=true -p:RunAnalyzersDuringBuild=true \
        -p:AnalysisModeSecurity=All -p:AnalysisLevelSecurity=latest > "$T/build.log" 2>&1
      echo $? > "$T/build.exit"
      if [ "$(cat "$T/build.exit")" = 0 ]; then
        while read -r p; do dotnet test "$p" -c Release --no-build --logger "trx;LogFileName=$(basename "$p" .csproj).trx" --results-directory "$T/trx" < /dev/null; done < "$T/unit-projects.txt" > "$T/test.log" 2>&1
      fi
      # Security tests: their own restore and build with NuGet Audit off, as in the security-tests job.
      while read -r p; do dotnet test "$p" -c Release -p:NuGetAudit=false --logger "trx;LogFileName=$(basename "$p" .csproj).trx" --results-directory "$T/trx-security" < /dev/null; done < "$T/security-projects.txt" > "$T/security-test.log" 2>&1
      true'
  if [ $? != 0 ] || [ ! -f "$TOOLS/restore.exit" ]; then
    # Docker itself failed (image pull, mount): nothing ran, so nothing is parsed.
    for c in PR-01 PR-01-CA PR-01-MED PR-06 PR-06-SEC; do h finish "$c" ERROR dotnet_container_failed --total 1 --detail "docker run failed"; done
  else
    code=1; [ "$(cat "$TOOLS/restore.exit")" = 0 ] && code=0
    h parse-dotnet --phase restore --log "$TOOLS/restore.log" --exit-code "$code" --vulnerable "$TOOLS/vulnerable.json"
    code=1; [ "$(cat "$TOOLS/build.exit" 2>/dev/null)" = 0 ] && code=0
    h parse-dotnet --phase build --log "$TOOLS/build.log" --exit-code "$code"
    h parse-trx --check PR-06 --glob "$TOOLS/trx/*.trx" --projects unit
    h parse-trx --check PR-06-SEC --glob "$TOOLS/trx-security/*.trx" --projects security
  fi
fi

echo "== verdict"
h aggregate --workflow pr-gate --event "${EVENT:-pull_request}" --results "$OUT/results" --findings "$OUT/findings" --out-dir "$OUT/archive" > /dev/null
code=$?
echo "verdict exit code $code; report: $OUT/archive/report.md"
exit $code
