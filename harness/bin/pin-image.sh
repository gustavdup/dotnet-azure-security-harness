#!/usr/bin/env bash
# Set HARNESS_IMAGE (the line marked "# harness-image") in every reusable workflow to the released
# image, pinned by digest. Run from the repo root on the release/vX.Y.Z branch. The line becomes the
# plain pinned reference: a release ignores the harness-image input, so a product repo cannot run
# another image through a released workflow.
#   harness/bin/pin-image.sh ghcr.io/owner/dotnet-security-harness:3.0.0@sha256:<64 hex>
set -euo pipefail
ref="${1:?image reference with @sha256 digest}"
[[ "$ref" =~ ^[a-z0-9./_-]+:[A-Za-z0-9._-]+@sha256:[0-9a-f]{64}$ ]] || { echo "not image:tag@sha256:<digest>: $ref" >&2; exit 2; }
n=0
for f in .github/workflows/*.yml; do
  if grep -q '^  HARNESS_IMAGE: .* # harness-image$' "$f"; then
    sed -i.bak -E "s#^  HARNESS_IMAGE: .* \# harness-image\$#  HARNESS_IMAGE: '$ref' \# harness-image#" "$f" && rm -f "$f.bak"
    n=$((n + 1))
  fi
done
echo "pinned $ref in $n workflow(s)"
[ "$n" -ge 4 ] || { echo "expected the four harness workflows that run harness code" >&2; exit 1; }
