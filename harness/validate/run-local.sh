#!/usr/bin/env bash
# Run the pr-gate checks locally with Docker, the same way the workflow does, against a repo
# folder that has the harness overlaid. Nothing is pushed or posted (no Teams, no Azure).
#
# usage: harness/validate/run-local.sh <repo dir> <out dir> [<base ref for the commit range>]
#   <repo dir>  a git checkout with .github/ and harness/ from the harness overlay. Its files are data:
#               the harness code, rules and scanner configs come from the tree this script is in
#               (HARNESS_HOME), never from <repo dir>, and Python never imports from it (3.3.0 fix A2).
#   <out dir>   results, reports and the verdict are written here (outside the repo)
#   <base ref>  e.g. origin/main; default: the whole history of HEAD
#
# Needs: docker, python3.12 with harness/requirements.txt installed (--require-hashes).
# Set PYTHON to pick the interpreter, SKIP_DOTNET=1 to skip the build and tests.
set -uo pipefail

REPO=$(cd "$1" && pwd); OUT=$(mkdir -p "$2" && cd "$2" && pwd); BASE=${3:-}
HARNESS_HOME=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
PY=${PYTHON:-python3.12}
DOTNET_IMAGE=mcr.microsoft.com/dotnet/sdk:10.0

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
# Scanner images: the same pins as the workflows, from harness/images/<tool>/Dockerfile.
pins=$("$PY" -P -m harnesslib image-pins) || { echo "scanner image pins unreadable" >&2; exit 3; }
eval "$(printf '%s\n' "$pins" | sed -n 's/^\([A-Z_]*_IMAGE\)=\(.*\)$/\1="\2"/p')"
rm -rf "$OUT/results" "$OUT/findings"; mkdir -p "$OUT/results" "$OUT/archive" "$OUT/tools"
h() { (cd "$REPO" && "$PY" -P -m harnesslib "$@"); }
# Where the app lives: APP_ROOT, APP_SOLUTION (relative to APP_ROOT), APP_GLOBAL_JSON, APP_INFRA_DIR.
app=$(h app-env) || { echo "harness/config/app.yml: configuration error" >&2; exit 3; }
eval "$(printf '%s\n' "$app" | sed -n 's/^\(APP_[A-Z_]*\)=\(.*\)$/\1="\2"/p')"

echo "== PR-04 gitleaks"
h start PR-04; h start PR-04-KEYS
range=${BASE:+$BASE..HEAD}; range=${range:-HEAD}
docker run --rm -v "$REPO":/repo -v "$HARNESS_HOME":/harness:ro -v "$OUT/tools":/out "$GITLEAKS_IMAGE" git /repo --config /harness/github/pr-gate/PR-04-gitleaks/gitleaks.toml \
  --log-opts="$range" --report-format json --report-path /out/gitleaks-git.json --redact --exit-code 0 --no-banner >/dev/null 2>&1
docker run --rm -v "$REPO":/repo -v "$HARNESS_HOME":/harness:ro -v "$OUT/tools":/out "$GITLEAKS_IMAGE" dir /repo --config /harness/github/pr-gate/PR-04-gitleaks/gitleaks.toml \
  --report-format json --report-path /out/gitleaks-dir.json --redact --exit-code 0 --no-banner >/dev/null 2>&1
h parse-gitleaks --report git="$OUT/tools/gitleaks-git.json" --report dir="$OUT/tools/gitleaks-dir.json"
h keyfiles

echo "== PR-02, PR-05 semgrep"
h start PR-02; h start PR-05
extra=(); diff=()
if [ -n "$BASE" ]; then extra=(--baseline-commit "$(git -C "$REPO" rev-parse "$BASE")"); diff=(--diff-aware); fi
# The harness's root .semgrepignore (no default ignore list) and the gate's flags (3.3.0 fix A2, I16).
# The repo is the user's own checkout: put back its .semgrepignore (or remove ours) when the script ends.
if git -C "$REPO" ls-files --error-unmatch .semgrepignore >/dev/null 2>&1; then
  trap 'git -C "$REPO" checkout -q -- .semgrepignore' EXIT
elif [ -e "$REPO/.semgrepignore" ]; then
  cp -p "$REPO/.semgrepignore" "$OUT/tools/semgrepignore.saved"
  trap 'cp -p "$OUT/tools/semgrepignore.saved" "$REPO/.semgrepignore"' EXIT
else
  trap 'rm -f "$REPO/.semgrepignore"' EXIT
fi
h semgrep-ignorefile --dir "$REPO" || exit 3
docker run --rm -v "$REPO":/src -v "$HARNESS_HOME":/harness:ro -v "$OUT/tools":/out -w /src "$SEMGREP_IMAGE" sh -c \
  'git config --global --add safe.directory /src && semgrep scan --config p/csharp --config p/secrets --config /harness/github/pr-gate/PR-02-semgrep/rules --config /harness/github/pr-gate/PR-05-abp-guard/rules \
   --metrics=off --verbose --max-target-bytes 0 --json --output /out/semgrep.json --disable-nosem --exclude harness "$@"' semgrep ${extra[@]+"${extra[@]}"} >/dev/null 2>&1
h parse-semgrep --report "$OUT/tools/semgrep.json" ${diff[@]+"${diff[@]}"} --baseline "$(h path baseline:semgrep)"

echo "== PR-07 checkov, PR-07-BASICAUTH"
h start PR-07; h start PR-07-BASICAUTH
CUSTOM=/harness/github/pr-gate/PR-07-checkov/custom-checks
docker run --rm -v "$REPO":/repo -v "$HARNESS_HOME":/harness:ro -w /repo "$CHECKOV_IMAGE" -f /harness/github/pr-gate/PR-07-checkov/canary/public-blob.bicep \
  --framework bicep --external-checks-dir "$CUSTOM" --compact --soft-fail -o json > "$OUT/tools/checkov-canary.json" 2>/dev/null
if h checkov-canary --report "$OUT/tools/checkov-canary.json"; then
  docker run --rm -v "$REPO":/repo -v "$HARNESS_HOME":/harness:ro -w /repo "$CHECKOV_IMAGE" -d "$APP_INFRA_DIR" --framework bicep --external-checks-dir "$CUSTOM" \
    --compact --soft-fail -o json > "$OUT/tools/checkov.json" 2>/dev/null
else
  rm -f "$OUT/tools/checkov.json"   # PR-07 records ERROR (report unreadable), never PASS
fi
h parse-checkov --report "$OUT/tools/checkov.json" --baseline "$(h path baseline:checkov)" --dir "$APP_INFRA_DIR"
h bicep-guard

echo "== PR-09 currency, WF-01"
changed=()
if [ -n "$BASE" ] && git -C "$REPO" diff --name-only "$BASE...HEAD" | grep -qxF "$APP_GLOBAL_JSON"; then changed=(--changed); fi
h currency --check PR-09 ${changed[@]+"${changed[@]}"}
h wf-guard

if [ "${SKIP_DOTNET:-0}" != "1" ]; then
  echo "== PR-01, PR-06 build and unit tests, PR-06-SEC security tests (Docker SDK image)"
  for c in PR-01 PR-01-CA PR-01-MED PR-06 PR-06-SEC; do h start "$c"; done
  h nuget-props --out "$OUT/tools/harness-nuget-audit.props"
  h test-projects --kind unit --from-root > "$OUT/tools/unit-projects.txt"
  h test-projects --kind security --from-root > "$OUT/tools/security-projects.txt"
  # dotnet runs inside APP_ROOT so the app's global.json applies.
  docker run --rm -e CI=true -e SLN="$APP_SOLUTION" -v "$REPO":/src -v "$OUT/tools":/props -v harness-nuget:/root/.nuget/packages -w "/src/$APP_ROOT" \
    "$DOTNET_IMAGE" sh -c 'dotnet restore "$SLN" -p:CustomAfterMicrosoftCommonProps=/props/harness-nuget-audit.props > /props/restore.log 2>&1; echo $? > /props/restore.exit;
      dotnet build "$SLN" -c Release -p:CustomAfterMicrosoftCommonProps=/props/harness-nuget-audit.props -p:NuGetAudit=false > /props/build.log 2>&1; echo $? > /props/build.exit;
      if [ "$(cat /props/build.exit)" = 0 ]; then
        while read -r p; do dotnet test "$p" -c Release --no-build --logger "trx;LogFileName=$(basename "$p" .csproj).trx" --results-directory /props/trx < /dev/null; done < /props/unit-projects.txt > /props/test.log 2>&1
      fi
      # Security tests: their own restore and build with NuGet Audit off, as in the security-tests job.
      while read -r p; do dotnet test "$p" -c Release -p:NuGetAudit=false --logger "trx;LogFileName=$(basename "$p" .csproj).trx" --results-directory /props/trx-security < /dev/null; done < /props/security-projects.txt > /props/security-test.log 2>&1
      true'
  cat "$OUT/tools/restore.log" "$OUT/tools/build.log" > "$OUT/tools/dotnet.log" 2>/dev/null
  code=0; [ "$(cat "$OUT/tools/restore.exit" 2>/dev/null)" = 0 ] && [ "$(cat "$OUT/tools/build.exit" 2>/dev/null)" = 0 ] || code=1
  h parse-dotnet --log "$OUT/tools/dotnet.log" --exit-code "$code"
  h parse-trx --check PR-06 --glob "$OUT/tools/trx/*.trx" --projects unit
  h parse-trx --check PR-06-SEC --glob "$OUT/tools/trx-security/*.trx" --projects security
fi

echo "== verdict"
h aggregate --workflow pr-gate --event "${EVENT:-pull_request}" --results "$OUT/results" --findings "$OUT/findings" --out-dir "$OUT/archive" > /dev/null
code=$?
echo "verdict exit code $code; report: $OUT/archive/report.md"
exit $code
