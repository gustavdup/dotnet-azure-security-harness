#!/usr/bin/env bash
# What is in a built harness image, compared with the source tree it was built from (SEC10-2).
#   image-tree-check.sh <image-harness-dir> <repo-root>
# <image-harness-dir>: the image's /harness, copied out (docker create + docker cp). <repo-root>: the
# checkout the image was built from, after the build wrote harness/SOURCE.
# The image must hold exactly: every file git tracks under harness/ (same bytes), SOURCE (the same as
# harness/SOURCE in the checkout) and workflows/<name>.yml for every tracked .github/workflows/*.yml
# (same bytes). Nothing more, nothing less: a line added to an ignore file (.dockerignore,
# Dockerfile.dockerignore) that leaves files out of the image fails here, whatever it names.
# Every rule folder (github/pr-gate/*/rules) must hold as many rule files in the image as in the
# source, and at least one: Semgrep skips an empty rule folder without an error, so an emptied folder
# would switch the harness's own rules off in every product repo with the checks still passing.
# Agent-locked (harnesslib/agentpaths.py). Self-contained: git and coreutils only, no harness code.
# Exit 0: the image matches; 1: it does not (each difference on stderr); 2: usage.
set -euo pipefail
export LC_ALL=C
img="${1:-}" repo="${2:-}"
if [ -z "$img" ] || [ -z "$repo" ] || [ ! -d "$img" ] || [ ! -d "$repo/harness" ]; then
  echo "usage: image-tree-check.sh <image-harness-dir> <repo-root>" >&2
  exit 2
fi
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
bad=0
TAB=$'\t'
fail() { echo "::error title=harness image::$*" >&2; bad=1; }

# What the image must hold: <path in the image>\t<path in the checkout>, one per line.
git -C "$repo" ls-files -z -- harness | tr '\0' '\n' | grep -v '^$' > "$work/tracked" || true
if [ ! -s "$work/tracked" ]; then
  echo "::error title=harness image::git lists no file under harness/ in $repo" >&2
  exit 1
fi
if grep -q $'[\t]' "$work/tracked"; then
  echo "::error title=harness image::a tracked path under harness/ holds a tab; cannot compare" >&2
  exit 1
fi
{
  sed "s|^harness/\(.*\)\$|\1${TAB}harness/\1|" "$work/tracked"
  printf 'SOURCE\tharness/SOURCE\n'
  git -C "$repo" ls-files -z -- '.github/workflows/*.yml' | tr '\0' '\n' | grep -v '^$' | grep -v '^\.github/workflows/.*/' |
    sed "s|^\.github/workflows/\(.*\)\$|workflows/\1${TAB}.github/workflows/\1|" || true
} | sort -u > "$work/expected"
cut -f1 "$work/expected" | sort -u > "$work/want"
(cd "$img" && find . \( -type f -o -type l \) -print | sed 's|^\./||' | sort -u) > "$work/have"

missing=$(comm -23 "$work/want" "$work/have")
extra=$(comm -13 "$work/want" "$work/have")
if [ -n "$missing" ]; then
  fail "$(printf '%s\n' "$missing" | wc -l | tr -d ' ') file(s) of the source tree are not in the image (an ignore file leaves them out?): $(printf '%s\n' "$missing" | head -20 | tr '\n' ' ')"
fi
if [ -n "$extra" ]; then
  fail "$(printf '%s\n' "$extra" | wc -l | tr -d ' ') file(s) in the image are not in the source tree: $(printf '%s\n' "$extra" | head -20 | tr '\n' ' ')"
fi

# The same bytes for every file both hold.
changed=0
while IFS=$'\t' read -r in_img in_repo; do
  [ -e "$img/$in_img" ] || [ -L "$img/$in_img" ] || continue
  if [ -L "$img/$in_img" ] || [ -L "$repo/$in_repo" ]; then
    [ "$(readlink "$img/$in_img" 2>/dev/null)" = "$(readlink "$repo/$in_repo" 2>/dev/null)" ] && continue
  elif [ -f "$repo/$in_repo" ] && cmp -s "$img/$in_img" "$repo/$in_repo"; then
    continue
  fi
  changed=$((changed + 1))
  [ "$changed" -le 20 ] && fail "$in_img in the image differs from $in_repo"
done < "$work/expected"
[ "$changed" -le 20 ] || fail "... and $((changed - 20)) more file(s) differ"

# Rule folders and rule counts.
grep -E '^harness/github/pr-gate/[^/]+/rules/' "$work/tracked" | sed 's|^harness/||; s|/rules/.*$|/rules|' | sort -u > "$work/folders" || true
if [ ! -s "$work/folders" ]; then
  fail "the source tree has no rule folder (github/pr-gate/*/rules)"
fi
while read -r folder; do
  src=$(grep -cE "^harness/${folder//./\\.}/[^/]+\.ya?ml$" "$work/tracked" || true)
  got=0
  if [ -d "$img/$folder" ]; then
    got=$(find "$img/$folder" -maxdepth 1 -type f \( -name '*.yml' -o -name '*.yaml' \) | wc -l | tr -d ' ')
  fi
  echo "rule folder $folder: $got rule file(s) in the image, $src in the source tree"
  if [ "$src" = 0 ]; then
    fail "rule folder $folder holds no rule file in the source tree"
  elif [ "$got" != "$src" ]; then
    fail "rule folder $folder: $got rule file(s) in the image, $src in the source tree"
  fi
done < "$work/folders"

if [ "$bad" != 0 ]; then
  echo "harness image: does NOT match the source tree" >&2
  exit 1
fi
echo "harness image: $(wc -l < "$work/want" | tr -d ' ') files, the same as the source tree"
