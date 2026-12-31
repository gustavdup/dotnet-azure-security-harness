#!/usr/bin/env bash
# Set HARNESS_IMAGE (the line marked "# harness-image") in every reusable workflow to the released
# image, pinned by digest. Run from the repo root on the release commit (harness/README.md#releasing-the-harness). The
# line becomes the plain pinned reference: a release ignores the harness-image input, so a product
# repo cannot run another image through a released workflow.
#   harness/bin/pin-image.sh ghcr.io/owner/harness:3.0.0@sha256:<64 hex>
# Every workflow file whose HARNESS_IMAGE line carries "# harness-image" (any spacing) must be
# rewritten; one that is not (a line that drifted from the exact form) fails the script, and so does
# finding fewer than MIN_PINNED files. harnesslib.releasecheck checks the same on the tag.
set -euo pipefail
MIN_PINNED=9   # pr-gate, repo-nightly, repo-watch, dependabot-auto-merge, full-scan, self-improve, pin-check, addon-integrity, beta (4.0.0-beta.7)
ref="${1:?image reference with @sha256 digest}"
[[ "$ref" =~ ^[a-z0-9./_-]+:[A-Za-z0-9._-]+@sha256:[0-9a-f]{64}$ ]] || { echo "not image:tag@sha256:<digest>: $ref" >&2; exit 2; }
files=()
bad=()
for f in .github/workflows/*.yml; do
  # Loose: any HARNESS_IMAGE line with the marker comment, whatever the spacing.
  grep -qE '^[[:space:]]*HARNESS_IMAGE:.*#[[:space:]]*harness-image[[:space:]]*$' "$f" || continue
  # Strict: exactly one such line per file, in the form the rewrite expects.
  if [ "$(grep -cE '^  HARNESS_IMAGE: .* # harness-image$' "$f")" = 1 ] \
     && [ "$(grep -cE '^[[:space:]]*HARNESS_IMAGE:.*#[[:space:]]*harness-image[[:space:]]*$' "$f")" = 1 ]; then
    files+=("$f")
  else
    bad+=("$f")
  fi
done
found=$(( ${#files[@]} + ${#bad[@]} ))
# Check everything before changing anything: a failed run leaves the tree as it was.
if [ "${#bad[@]}" -gt 0 ]; then
  echo "nothing pinned: the HARNESS_IMAGE line is not exactly '  HARNESS_IMAGE: <value> # harness-image' (two spaces, one line per file) in: ${bad[*]}" >&2
  exit 1
fi
[ "$found" -ge "$MIN_PINNED" ] || { echo "nothing pinned: expected at least $MIN_PINNED workflows with the # harness-image line, found $found" >&2; exit 1; }
for f in "${files[@]}"; do
  sed -i.bak -E "s#^  HARNESS_IMAGE: .* \# harness-image\$#  HARNESS_IMAGE: '$ref' \# harness-image#" "$f" && rm -f "$f.bak"
done
echo "pinned $ref in all ${#files[@]} workflow(s) that carry the # harness-image line"
