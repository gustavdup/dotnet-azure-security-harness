#!/usr/bin/env bash
# self-improve.yml, job si-code: the commit the change is made on (group W1, plan 3.7 and 3.8).
#
#   si-parent.sh DIR        (DIR: the start record, si-start-record.sh)
#
# The task pull request's head (DIR/pr), else the task branch's head when it exists, else the
# Dependabot pull request's head (harness-si/dep-<n>: the fix starts from Dependabot's own commit),
# else the default branch's head. Read with the job's read-only token (GH_TOKEN, gh api). Writes
# DIR/parent and sha=<commit> to $GITHUB_OUTPUT. The push job checks out the same commit; the runner
# refuses to push when the branch moved meanwhile.
set -euo pipefail
: "${GITHUB_OUTPUT:?}" "${GITHUB_REPOSITORY:?}"
dir="${1:?}"
read_file() { [ -s "$dir/$1" ] && cat "$dir/$1" || true; }
repo="$GITHUB_REPOSITORY"
pr=$(read_file pr) branch=$(read_file branch) dep=$(read_file dependabot_pr)
sha=""
if [ -n "$pr" ]; then
  sha=$(gh api "repos/$repo/pulls/$pr" --jq .head.sha)
elif [ -n "$branch" ] && sha=$(gh api "repos/$repo/branches/$branch" --jq .commit.sha 2>/dev/null); then
  :
elif [ -n "$dep" ]; then
  sha=$(gh api "repos/$repo/pulls/$dep" --jq .head.sha)
else
  default=$(gh api "repos/$repo" --jq .default_branch)
  sha=$(gh api "repos/$repo/branches/$default" --jq .commit.sha)
fi
[[ "$sha" =~ ^[0-9a-f]{40}$ ]] || { echo "si-parent: no parent commit could be read" >&2; exit 2; }
printf '%s' "$sha" > "$dir/parent"
echo "sha=$sha" >> "$GITHUB_OUTPUT"
echo "parent commit: $sha"
