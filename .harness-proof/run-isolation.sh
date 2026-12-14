#!/bin/sh
# Attribution run for the xUnit gates: for each plant commit on `planted`, clone `main`,
# cherry-pick that one commit, and run the security gate tests. Shows which test fails for
# which plant, without the noise of the other plants (for example P02 also stops the
# Production host that T04 boots).
#
# usage: .harness-proof/run-isolation.sh <output dir>
set -u
OUT="$1"
REPO="$(cd "$(dirname "$0")/.." && pwd)"
SDK_IMAGE="mcr.microsoft.com/dotnet/sdk:10.0"
mkdir -p "$OUT"

git -C "$REPO" log --reverse --format='%H %s' main..planted | grep ' Plant P' | while read -r sha subject; do
  id=$(echo "$subject" | sed -E 's/^Plant (P[0-9]+):.*/\1/')
  dir="$OUT/$id"
  rm -rf "${dir:?}"
  git clone -q --single-branch --branch main "$REPO" "$dir"
  git -C "$dir" fetch -q "$REPO" planted
  git -C "$dir" -c user.name=proof -c user.email=proof@example.invalid cherry-pick "$sha" > "$dir.cherry-pick.txt" 2>&1 \
    || { echo "$id cherry-pick failed" | tee -a "$OUT/summary.txt"; continue; }
  docker run --rm -v "$dir":/src -v harness-nuget:/root/.nuget/packages -w /src \
    -e CI=true -e DOTNET_CLI_TELEMETRY_OPTOUT=1 -e DOTNET_NOLOGO=1 "$SDK_IMAGE" \
    sh -c "dotnet build HarnessSample.sln -v q > /dev/null 2>&1; \
           dotnet test test/HarnessSample.SecurityTests --no-build; \
           dotnet test test/HarnessSample.ProductionExposureTests --no-build" > "$dir.tests.txt" 2>&1 < /dev/null
  failed=$(grep -E '^[[:space:]]+Failed HarnessSample' "$dir.tests.txt" | sed -E 's/^[[:space:]]+Failed HarnessSample\.[A-Za-z]+\.//; s/ \[.*//; s/\(path: .*//' | sort -u | tr '\n' ' ')
  totals=$(grep -E '^(Passed|Failed)!' "$dir.tests.txt" | sed -E 's/ - Failed: +([0-9]+), Passed: +([0-9]+).*- (HarnessSample\.[A-Za-z]+)\.dll.*/ \3 failed=\1 passed=\2/' | tr '\n' ' ')
  echo "$id | $totals | ${failed:-none}" | tee -a "$OUT/summary.txt"
done
