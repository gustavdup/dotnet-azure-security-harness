#!/usr/bin/env bash
# What is in a built harness image, compared with the source tree it was built from (SEC10-2).
#   image-tree-check.sh <image-harness-dir> <repo-root>
# <image-harness-dir>: the image's /harness, copied out (docker create + docker cp). <repo-root>: the
# checkout the image was built from, after the build wrote harness/SOURCE. Files are compared with the
# blobs of the checked-out commit (HEAD), so a file changed on the runner after the checkout fails too.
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

# What the image must hold, from the commit (HEAD), not the working tree: a file changed on the runner
# after the checkout is a difference too. One line each: <path in the image>\t<path in the repo>\t<blob>\t<mode>.
git -C "$repo" ls-tree -r -z HEAD -- harness .github/workflows | tr '\0' '\n' | grep -v '^$' > "$work/tree" || true
sed -n "s|^\([0-9]*\) blob \([0-9a-f]*\)${TAB}\(harness/.*\)\$|\3|p" "$work/tree" > "$work/tracked"
if [ ! -s "$work/tracked" ]; then
  echo "::error title=harness image::the commit holds no file under harness/ in $repo" >&2
  exit 1
fi
if [ -n "$(awk -F'\t' 'NF != 2' "$work/tree")" ]; then
  echo "::error title=harness image::a path in the commit holds a tab or a line break; cannot compare" >&2
  exit 1
fi
{
  # SOURCE is written by the build (the repo it was built in): compared with that file, not the blob.
  sed -n "s|^\([0-9]*\) blob \([0-9a-f]*\)${TAB}harness/\(.*\)\$|\3${TAB}harness/\3${TAB}\2${TAB}\1|p" "$work/tree" |
    grep -v "^SOURCE${TAB}" || true
  printf 'SOURCE\tharness/SOURCE\t-\t-\n'
  sed -n "s|^\([0-9]*\) blob \([0-9a-f]*\)${TAB}\.github/workflows/\([^/]*\.yml\)\$|workflows/\3${TAB}.github/workflows/\3${TAB}\2${TAB}\1|p" "$work/tree"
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

# The same bytes as the commit's blob for every file both hold (SOURCE: the file the build wrote).
: > "$work/diff"
: > "$work/hashme"
while IFS=$'\t' read -r in_img in_repo blob mode; do
  if [ ! -e "$img/$in_img" ] && [ ! -L "$img/$in_img" ]; then continue; fi
  if [ "$blob" = "-" ]; then
    { [ -f "$repo/$in_repo" ] && [ ! -L "$img/$in_img" ] && cmp -s "$img/$in_img" "$repo/$in_repo"; } || echo "$in_img${TAB}$in_repo" >> "$work/diff"
  elif [ "$mode" = 120000 ] || [ -L "$img/$in_img" ]; then
    { [ "$mode" = 120000 ] && [ -L "$img/$in_img" ] &&
      [ "$(readlink "$img/$in_img")" = "$(git -C "$repo" cat-file blob "$blob")" ]; } || echo "$in_img${TAB}$in_repo" >> "$work/diff"
  else
    printf '%s\t%s\t%s\n' "$in_img" "$in_repo" "$blob" >> "$work/hashme"
  fi
done < "$work/expected"
if [ -s "$work/hashme" ]; then
  cut -f1 "$work/hashme" | sed "s|^|$img/|" | git -C "$repo" hash-object --no-filters --stdin-paths > "$work/got"
  paste "$work/hashme" "$work/got" | awk -F'\t' '$3 != $4 { print $1 "\t" $2 }' >> "$work/diff"
fi
changed=$(wc -l < "$work/diff" | tr -d ' ')
while IFS=$'\t' read -r in_img in_repo; do
  fail "$in_img in the image differs from $in_repo"
done < <(head -20 "$work/diff")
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
