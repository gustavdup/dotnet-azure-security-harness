#!/bin/sh
# Local proof run for the HarnessSample test target. Runs the xUnit gates and the four scanners
# against one branch, using the tools' official Docker images. Nothing is pushed or published.
#
# usage: .harness-proof/run-proof.sh <branch> <output dir>
#   e.g. .harness-proof/run-proof.sh planted /tmp/proof/planted
#
# The branch is cloned twice into the output dir: a pristine copy for the scanners (no bin/ or
# obj/ folders, so trivy reads only committed lock files) and a build copy for the tests.
# Reports go to the output dir, outside the scanned tree, so no scanner reads another's report.
set -u
BRANCH="$1"
OUT="$2"
REPO="$(cd "$(dirname "$0")/.." && pwd)"

SDK_IMAGE="mcr.microsoft.com/dotnet/sdk:10.0"
GITLEAKS_IMAGE="zricethezav/gitleaks:v8.30.1"
SEMGREP_IMAGE="semgrep/semgrep:1.188.0"
TRIVY_IMAGE="aquasec/trivy:0.77.0"
CHECKOV_IMAGE="bridgecrew/checkov:3.4.15"

rm -rf "${OUT:?}" && mkdir -p "$OUT"
git clone -q --single-branch --branch "$BRANCH" "$REPO" "$OUT/scan"
git clone -q --single-branch --branch "$BRANCH" "$REPO" "$OUT/build"
git -C "$OUT/scan" log --oneline > "$OUT/commits.txt"

echo "== xUnit (build and test) =="
docker run --rm -v "$OUT/build":/src -v harness-nuget:/root/.nuget/packages -w /src \
  -e CI=true -e DOTNET_CLI_TELEMETRY_OPTOUT=1 -e DOTNET_NOLOGO=1 "$SDK_IMAGE" \
  sh -c "dotnet --version && dotnet build HarnessSample.sln -v q 2>&1 | grep -E 'warning NU19|error|Build succeeded' | sed 's/ \[.*//' | sort -u; \
         dotnet test HarnessSample.sln --no-build --logger 'trx;LogFilePrefix=tests' --results-directory /src/TestResults" \
  > "$OUT/xunit.txt" 2>&1
echo "xunit exit $?" >> "$OUT/xunit.txt"

echo "== gitleaks (branch history, default rules plus .harness-proof/gitleaks.toml) =="
docker run --rm -v "$OUT/scan":/repo -v "$OUT":/out "$GITLEAKS_IMAGE" git /repo \
  --config /repo/.harness-proof/gitleaks.toml --log-opts="$BRANCH" \
  --report-format json --report-path /out/gitleaks-git.json --redact --no-banner --exit-code 0 > "$OUT/gitleaks-git.txt" 2>&1
echo "== gitleaks (working tree, default rules plus .harness-proof/gitleaks.toml) =="
docker run --rm -v "$OUT/scan":/repo -v "$OUT":/out "$GITLEAKS_IMAGE" dir /repo \
  --config /repo/.harness-proof/gitleaks.toml \
  --report-format json --report-path /out/gitleaks-dir.json --redact --no-banner --exit-code 0 > "$OUT/gitleaks-dir.txt" 2>&1
echo "== gitleaks (default rules only, working tree) =="
docker run --rm -v "$OUT/scan":/repo -v "$OUT":/out "$GITLEAKS_IMAGE" dir /repo \
  --report-format json --report-path /out/gitleaks-default.json --redact --no-banner --exit-code 0 > "$OUT/gitleaks-default.txt" 2>&1

echo "== semgrep CE (p/csharp, p/secrets) =="
docker run --rm -v "$OUT/scan":/src -v "$OUT":/out -w /src "$SEMGREP_IMAGE" \
  semgrep scan --config p/csharp --config p/secrets --metrics=off --quiet \
  --json --output /out/semgrep.json > "$OUT/semgrep.txt" 2>&1

echo "== trivy fs (vuln, secret) =="
docker run --rm -v "$OUT/scan":/src -v "$OUT":/out -v harness-trivy-cache:/root/.cache "$TRIVY_IMAGE" \
  fs --scanners vuln,secret --ignorefile /src/.trivyignore --skip-dirs /src/.git \
  --format json --output /out/trivy.json --quiet /src > "$OUT/trivy.txt" 2>&1

echo "== checkov (infra/) =="
docker run --rm -v "$OUT/scan/infra":/tf "$CHECKOV_IMAGE" -d /tf --framework bicep --compact --quiet \
  -o json > "$OUT/checkov.json" 2> "$OUT/checkov.err"

echo "done: $OUT"
