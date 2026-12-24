#!/bin/sh
# Install the local secret hook into a product repo (harness/README.md#local-secret-hook).
# Run it from the harness release tree you install from, like repo-baseline init:
#
#   harness/bin/install-hooks.sh --target ../my-app            # copy .githooks/ and turn it on in that clone
#   harness/bin/install-hooks.sh --target ../my-app --msbuild  # also wire the build so every clone turns it on
#   harness/bin/install-hooks.sh --target ../my-app --no-enable
#
# It writes <target>/.githooks/: pre-commit, githooks.targets, .gitattributes and gitleaks.toml (the
# harness's PR-04 Gitleaks config merged with the default rules it extends, so the hook finds what the
# pull request gate finds). Re-run it
# after each harness upgrade so the copy follows the gate. Then commit .githooks/ (and
# Directory.Build.targets with --msbuild) in a pull request; CODEOWNERS should own /.githooks/.
#
# Turning it on sets `git config core.hooksPath .githooks` in the target clone, only when
# core.hooksPath is not set already and the clone has no .git/hooks/pre-commit of its own.
set -eu

here=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)    # the harness/ folder
target=.
enable=1
msbuild=0
while [ $# -gt 0 ]; do
  case "$1" in
    --target) target="${2:?--target needs a path}"; shift 2 ;;
    --no-enable) enable=0; shift ;;
    --msbuild) msbuild=1; shift ;;
    -h|--help) sed -n '2,16p' "$0"; exit 0 ;;
    *) echo "install-hooks: unknown argument $1" >&2; exit 2 ;;
  esac
done

top=$(git -C "$target" rev-parse --show-toplevel 2>/dev/null) || { echo "install-hooks: $target is not inside a git work tree" >&2; exit 2; }
src="$here/templates/githooks"
config="$here/github/pr-gate/PR-04-gitleaks/gitleaks.toml"
defaults="$here/github/pr-gate/PR-04-gitleaks/default/gitleaks.toml"
[ -f "$src/pre-commit" ] && [ -f "$config" ] && [ -f "$defaults" ] || { echo "install-hooks: run this from a harness tree (missing $src/pre-commit, $config or $defaults)" >&2; exit 2; }
# The gate's config extends the vendored default rules by an absolute path (/harness/...), which a local
# Gitleaks cannot open. The hook gets one merged file instead: the vendored default config, then the
# harness's rules and allowlists without their `title` line and `[extend]` table. Gitleaks 8.25 or later.
grep -q '^\[extend\]$' "$config" || { echo "install-hooks: $config has no [extend] table; cannot merge it" >&2; exit 2; }
version=$(cat "$here/VERSION" 2>/dev/null || echo unknown)

mkdir -p "$top/.githooks"
cp "$src/pre-commit" "$src/githooks.targets" "$src/.gitattributes" "$top/.githooks/"
chmod 755 "$top/.githooks/pre-commit"
{
  echo "# Written by the security harness $version (harness/bin/install-hooks.sh): harness/github/pr-gate/PR-04-gitleaks/"
  echo "# default/gitleaks.toml, then gitleaks.toml merged in. Do not edit here: change the harness config, and re-run"
  echo "# install-hooks.sh after each harness upgrade so the local hook finds what the pull request gate (PR-04) finds."
  echo
  # Gitleaks refuses [allowlist] next to [[allowlists]] in one file: the default's global allowlist
  # becomes the first [[allowlists]] entry (the same allowlist; upstream marks it "TODO: change to").
  sed 's/^\[allowlist\]$/[[allowlists]]/' "$defaults"
  echo
  echo "# ---- harness rules (harness/github/pr-gate/PR-04-gitleaks/gitleaks.toml) ----"
  # Drop the top-level title (the default config has one) and the [extend] table with its keys.
  awk 'BEGIN { top = 1; ext = 0 }
       /^\[extend\]$/ { ext = 1; top = 0; next }
       /^\[/ { ext = 0; top = 0 }
       ext && /^[A-Za-z_]+[ \t]*=/ { next }
       top && /^title[ \t]*=/ { next }
       { print }' "$config"
} > "$top/.githooks/gitleaks.toml"
echo "wrote $top/.githooks/ (pre-commit, githooks.targets, .gitattributes, gitleaks.toml from harness $version)"

if [ "$enable" = 1 ]; then
  current=$(git -C "$top" config --get core.hooksPath 2>/dev/null || true)
  own=$(git -C "$top" rev-parse --path-format=absolute --git-path hooks/pre-commit 2>/dev/null || true)
  if [ "$current" = ".githooks" ]; then
    echo "core.hooksPath is .githooks already in this clone"
  elif [ -n "$current" ]; then
    echo "core.hooksPath is $current (another hook manager?): left alone. Call .githooks/pre-commit from your own pre-commit hook."
  elif [ -n "$own" ] && [ -e "$own" ]; then
    echo "this clone has its own hook $own: left alone. Call .githooks/pre-commit from it, or remove it and run: git config core.hooksPath .githooks"
  else
    git -C "$top" config core.hooksPath .githooks
    echo "turned on in this clone: git config core.hooksPath .githooks"
  fi
fi

if [ "$msbuild" = 1 ]; then
  import='  <Import Project="$(MSBuildThisFileDirectory).githooks/githooks.targets" Condition="Exists('"'"'$(MSBuildThisFileDirectory).githooks/githooks.targets'"'"')" />'
  dbt="$top/Directory.Build.targets"
  if [ ! -f "$dbt" ]; then
    printf '<Project>\n  <!-- Security harness: turn on the local secret hook on a developer build (.githooks/githooks.targets). -->\n%s\n</Project>\n' "$import" > "$dbt"
    echo "wrote $dbt with the hook import"
  elif grep -q 'githooks/githooks.targets' "$dbt"; then
    echo "$dbt imports githooks.targets already"
  else
    echo "$dbt exists: add this line inside its <Project> element (not changed by this script):"
    echo "$import"
  fi
fi

echo
echo "Next: in $top, commit .githooks/ in a pull request (git add .githooks; on Windows also"
echo "  git add --chmod=+x .githooks/pre-commit). Each developer needs Gitleaks 8.25+ (brew install gitleaks,"
echo "  winget install --id Gitleaks.Gitleaks); without it the hook prints a hint and lets commits through."
