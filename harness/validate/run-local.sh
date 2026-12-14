#!/usr/bin/env bash
# Run the pr-gate checks locally with Docker, the same way the workflow does, against a repo
# folder that has the harness overlaid. Nothing is pushed or posted (no Teams, no Azure).
#
# usage: harness/validate/run-local.sh <repo dir> <out dir> [<base ref for the commit range>]
#   <repo dir>  a git checkout with .github/ and harness/ from the harness overlay
#   <out dir>   results, reports and the verdict are written here (outside the repo)
#   <base ref>  e.g. origin/main; default: the whole history of HEAD
#
# Needs: docker, python3.12 with harness/requirements.txt installed (--require-hashes).
# Set PYTHON to pick the interpreter, SKIP_DOTNET=1 to skip the build and tests.
set -uo pipefail

REPO=$(cd "$1" && pwd); OUT=$(mkdir -p "$2" && cd "$2" && pwd); BASE=${3:-}
PY=${PYTHON:-python3.12}
GITLEAKS_IMAGE=zricethezav/gitleaks:v8.30.1@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f
SEMGREP_IMAGE=semgrep/semgrep:1.188.0@sha256:6b9720fe4840fd9469f9189ce61a8cfa5ff6200c786e7ef5a822c3ec58f880c8
CHECKOV_IMAGE=bridgecrew/checkov:3.4.15@sha256:acd111fb24e3d81856817aa2fbd113f39f0d40fcc895fb7670e5421731a053bc
DOTNET_IMAGE=mcr.microsoft.com/dotnet/sdk:10.0

export PYTHONPATH="$REPO/harness" HARNESS_REPO_ROOT="$REPO" HARNESS_RESULTS_DIR="$OUT/results" HARNESS_FINDINGS_DIR="$OUT/findings"
rm -rf "$OUT/results" "$OUT/findings"; mkdir -p "$OUT/results" "$OUT/archive" "$OUT/tools"
h() { (cd "$REPO" && "$PY" -m harnesslib "$@"); }

echo "== PR-04 gitleaks"
h start PR-04; h start PR-04-KEYS
range=${BASE:+$BASE..HEAD}; range=${range:-HEAD}
docker run --rm -v "$REPO":/repo -v "$OUT/tools":/out "$GITLEAKS_IMAGE" git /repo --config /repo/harness/config/gitleaks.toml \
  --log-opts="$range" --report-format json --report-path /out/gitleaks-git.json --redact --exit-code 0 --no-banner >/dev/null 2>&1
docker run --rm -v "$REPO":/repo -v "$OUT/tools":/out "$GITLEAKS_IMAGE" dir /repo --config /repo/harness/config/gitleaks.toml \
  --report-format json --report-path /out/gitleaks-dir.json --redact --exit-code 0 --no-banner >/dev/null 2>&1
h parse-gitleaks --report git="$OUT/tools/gitleaks-git.json" --report dir="$OUT/tools/gitleaks-dir.json"
h keyfiles

echo "== PR-02, PR-05 semgrep"
h start PR-02; h start PR-05
extra=(); diff=()
if [ -n "$BASE" ]; then extra=(--baseline-commit "$(git -C "$REPO" rev-parse "$BASE")"); diff=(--diff-aware); fi
docker run --rm -v "$REPO":/src -v "$OUT/tools":/out -w /src "$SEMGREP_IMAGE" sh -c \
  'git config --global --add safe.directory /src && semgrep scan --config p/csharp --config p/secrets --config harness/config/semgrep \
   --metrics=off --quiet --json --output /out/semgrep.json --exclude harness "$@"' semgrep ${extra[@]+"${extra[@]}"} >/dev/null 2>&1
h parse-semgrep --report "$OUT/tools/semgrep.json" ${diff[@]+"${diff[@]}"} --baseline harness/config/baselines/semgrep.baseline.json

echo "== PR-07 checkov, PR-07-BASICAUTH"
h start PR-07; h start PR-07-BASICAUTH
docker run --rm -v "$REPO":/repo -w /repo "$CHECKOV_IMAGE" -d infra --framework bicep --external-checks-dir harness/config/checkov \
  --compact --soft-fail -o json > "$OUT/tools/checkov.json" 2>/dev/null
h parse-checkov --report "$OUT/tools/checkov.json" --baseline harness/config/baselines/checkov.baseline.json
h bicep-guard

echo "== PR-09 currency, WF-01"
changed=()
if [ -n "$BASE" ] && git -C "$REPO" diff --name-only "$BASE...HEAD" | grep -qx global.json; then changed=(--changed); fi
h currency --check PR-09 ${changed[@]+"${changed[@]}"}
h wf-guard

if [ "${SKIP_DOTNET:-0}" != "1" ]; then
  echo "== PR-01, PR-06 build and unit tests, PR-06-SEC security tests (Docker SDK image)"
  for c in PR-01 PR-01-CA PR-01-MED PR-06 PR-06-SEC; do h start "$c"; done
  h nuget-props --out "$OUT/tools/harness-nuget-audit.props"
  h test-projects --kind unit > "$OUT/tools/unit-projects.txt"
  h test-projects --kind security > "$OUT/tools/security-projects.txt"
  docker run --rm -e CI=true -v "$REPO":/src -v "$OUT/tools":/props -v harness-nuget:/root/.nuget/packages -w /src \
    "$DOTNET_IMAGE" sh -c 'dotnet restore HarnessSample.sln -p:CustomAfterMicrosoftCommonProps=/props/harness-nuget-audit.props > /props/restore.log 2>&1; echo $? > /props/restore.exit;
      dotnet build HarnessSample.sln -c Release -p:CustomAfterMicrosoftCommonProps=/props/harness-nuget-audit.props -p:NuGetAudit=false > /props/build.log 2>&1; echo $? > /props/build.exit;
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
