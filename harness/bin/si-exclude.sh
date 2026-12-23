#!/usr/bin/env bash
# self-improve.yml, job si-code: keep build and test by-products out of the patch (FX-R4 LIVE4-11).
#
#   si-exclude.sh WORKDIR       (WORKDIR: the git checkout the AI works in)
#
# The patch is every change in the work tree against the parent commit, untracked files included
# (`git add -A`, runner.extract_patch). `dotnet build` and `dotnet test` write bin/, obj/ and
# TestResults/ there; a repo whose .gitignore lacks them would send them with the change, and the push
# job refuses a binary file or a path outside the task's category for the whole patch. These patterns
# go to WORKDIR/.git/info/exclude (local to this checkout, never pushed). Tracked files are not
# affected: a change to a tracked file under one of these folders is still in the patch.
set -euo pipefail
dir="${1:?usage: si-exclude.sh WORKDIR}"
info="$dir/.git/info"
[ -d "$dir/.git" ] || { echo "si-exclude: $dir is not a git checkout" >&2; exit 2; }
mkdir -p "$info"
{
  echo "# harness si-code: build and test by-products, never part of a self-improvement patch"
  printf '%s\n' "bin/" "obj/" "TestResults/" "*.trx" "*.binlog" ".vs/"
} >> "$info/exclude"
echo "si-exclude: build and test by-products kept out of the patch"
