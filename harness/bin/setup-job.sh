#!/usr/bin/env bash
# Job setup for every harness job, from the harness tree itself ($HARNESS_HOME): the hash-pinned
# Python dependencies, where the results go, the scanner image pins and where the app lives.
# Called by the reusable workflows after the harness tree is in place (extracted from the pinned
# harness image, or this repo's own harness/ folder). Writes to $GITHUB_ENV.
#   --no-app   a job that reads no app file (the PR comment job)
set -euo pipefail
: "${HARNESS_HOME:?}" "${GITHUB_ENV:?}" "${GITHUB_WORKSPACE:?}"
# Python never imports from the working folder (the checkout: a pull request could add a root
# harnesslib/, json.py or pip/) nor from the user site, here (-P) and in every later step ($GITHUB_ENV;
# the workflows also set both at the top). harness/README.md#trust-boundaries.
export PYTHONSAFEPATH=1 PYTHONNOUSERSITE=1
{ echo "PYTHONSAFEPATH=1"; echo "PYTHONNOUSERSITE=1"; } >> "$GITHUB_ENV"
# The harness writes its reports, results and state under harness-out/ and harness-state/. A
# checkout that already has either (committed to the repo) could hand a Record step a report this
# run never wrote: remove it and fail the job, before any scanner or Record step (3.3.0 fix I3).
# The Record steps that still run (if: always()) then find no report, so nothing reads as a pass.
for d in harness-out harness-state; do
  if [ -e "$GITHUB_WORKSPACE/$d" ] || [ -L "$GITHUB_WORKSPACE/$d" ]; then
    rm -rf "${GITHUB_WORKSPACE:?}/$d"
    echo "::error title=harness::the checkout already has $d/ (is it committed to the repo?). The harness writes its own there; remove it from the repo. Nothing in this job is recorded until then."
    exit 3
  fi
done
# SEC10-6: the requirements file names versions and hashes only. An option line (an index, find-links,
# a trusted host, an include, an editable install) or a URL or path requirement would say where the code
# comes from, and --require-hashes proves nothing when the same change writes the hash: refused here,
# before pip reads the file.
# Captured first, then tested with here-strings: no grep -q at the end of a pipe (SIGPIPE under pipefail).
req="$HARNESS_HOME/requirements.txt"
req_lines=$(LC_ALL=C grep -vE '^[[:space:]]*(#.*)?$' "$req" || true)
req_opts=$(LC_ALL=C grep -E '^[[:space:]]*-' <<< "$req_lines" || true)
if [ -n "$(LC_ALL=C grep -vE '^[[:space:]]*--hash=sha256:[0-9a-f]{64}[[:space:]]*\\?[[:space:]]*$' <<< "$req_opts" | grep -v '^$' || true)" ]; then
  echo "::error title=harness::$req holds an option line (only name==version and --hash=sha256: lines); nothing is installed"; exit 3
fi
if [ -n "$(LC_ALL=C grep -E '://|@|^[[:space:]]*[./~]' <<< "$req_lines" || true)" ]; then
  echo "::error title=harness::$req holds a URL or path requirement (only name==version and --hash=sha256: lines); nothing is installed"; exit 3
fi
python -P -m pip install --disable-pip-version-check --no-deps --require-hashes -r "$req"
mkdir -p "$GITHUB_WORKSPACE/harness-out/results" "$GITHUB_WORKSPACE/harness-out/archive"
export PYTHONPATH="$HARNESS_HOME/lib" HARNESS_REPO_ROOT="$GITHUB_WORKSPACE"
echo "Harness $(cat "$HARNESS_HOME/VERSION") from ${HARNESS_SOURCE_LABEL:-$HARNESS_HOME}; settings ${HARNESS_SETTINGS_DIR:-harness/config}"

# Lines from the helpers go to $GITHUB_ENV only in the shape this script expects (3.3.0 final fix
# R1-B2): the app values come from the repo's app.yml, so a value with a line break could add a
# line of its own (PYTHONPATH, BASH_ENV). Every line must be NAME=value for an expected name, each
# name once, with no control character, no U+0085 and no U+2028/U+2029 (checked on the bytes, so the
# runner's locale does not matter).
lines_ok() {  # lines_ok "<text>" "<name regex>" <expected count or 0 for any>
  local text="$1" names="$2" want="$3" n
  # Here-strings, not pipes: under pipefail a grep -q that matches early can kill printf with SIGPIPE,
  # the pipeline then fails and the bad line would pass (shellcheck SC2337).
  if LC_ALL=C grep -q $'[\x01-\x09\x0b-\x1f\x7f]' <<< "$text"; then return 1; fi
  if LC_ALL=C grep -q -e $'\xc2[\x80-\x9f]' -e $'\xe2\x80[\xa8\xa9]' <<< "$text"; then return 1; fi
  n=$(printf '%s\n' "$text" | LC_ALL=C grep -c '' || true)
  if [ "$want" != 0 ] && [ "$n" != "$want" ]; then return 1; fi
  if LC_ALL=C grep -vqE "^($names)=" <<< "$text"; then return 1; fi
  if [ "$(printf '%s\n' "$text" | cut -d= -f1 | LC_ALL=C sort | uniq -d)" != "" ]; then return 1; fi
  return 0
}

# One env var per scanner image (GITLEAKS_IMAGE, SEMGREP_IMAGE, ...). Fails on a pin without a digest.
pins=$(python -P -m harnesslib image-pins) || exit 3
if ! lines_ok "$pins" '[A-Z][A-Z0-9_]*_IMAGE' 0; then
  echo "::error title=harness::image-pins printed a line that is not NAME_IMAGE=value; nothing is written"; exit 3
fi
# The scanner images this job runs (3.3.1 M): from the harness repo's mirror on ghcr.io, a copy
# with the same digest (.github/workflows/mirror-scanners.yml), because anonymous Docker Hub pulls
# on shared runners hit its rate limit. Three tries with a pause; then the Docker Hub reference with
# the same digest, never a tag. The reference that pulled is exported, so the scanner step's docker
# run uses that local copy. A private mirror package is pulled with the job token in a throwaway
# Docker config, as the harness image is (no token left on disk for later steps).
pull_retry() {  # pull_retry <ref> <1: ghcr.io, may log in with the job token>
  local i
  for i in 1 2 3; do
    if docker pull -q "$1" >/dev/null 2>&1; then return 0; fi
    if [ "$2" = 1 ] && [ -n "${GH_TOKEN:-}" ] &&
       (dc=$(mktemp -d); trap 'rm -rf "$dc"' EXIT; export DOCKER_CONFIG="$dc"
        echo "$GH_TOKEN" | docker login ghcr.io -u "${GITHUB_ACTOR:-harness}" --password-stdin >/dev/null 2>&1 &&
        docker pull -q "$1" >/dev/null 2>&1); then
      return 0
    fi
    [ "$i" = 3 ] || sleep $((i * 5))
  done
  return 1
}
sources=$(python -P -m harnesslib image-sources) || exit 3
while read -r var hub mirror rest; do
  [ -n "$var" ] || continue
  digest="${hub##*@}"
  if [ -n "$rest" ] || [[ ! "$var" =~ ^[A-Z][A-Z0-9_]*_IMAGE$ ]] || [[ ! "$digest" =~ ^sha256:[0-9a-f]{64}$ ]] ||
     [[ ! "$mirror" =~ ^ghcr\.io/[a-z0-9._/-]+:[A-Za-z0-9._-]+@sha256:[0-9a-f]{64}$ ]] || [ "${mirror##*@}" != "$digest" ] ||
     ! LC_ALL=C grep -qxF "$var=$hub" <<< "$pins"; then
    echo "::error title=harness::image-sources printed a line that is not NAME_IMAGE <pinned ref> <mirror ref with the same digest>; nothing is written"; exit 3
  fi
  if pull_retry "$mirror" 1; then
    used="$mirror"; echo "$var from the harness mirror: $mirror"
  elif pull_retry "$hub" 0; then
    used="$hub"; echo "::warning title=harness::$var: the mirror $mirror could not be pulled (not mirrored yet, or no access); pulled $hub from Docker Hub, same digest"
  else
    used="$hub"; echo "::warning title=harness::$var: neither the mirror $mirror nor Docker Hub $hub could be pulled; the scanner step tries Docker Hub again and fails if it cannot"
  fi
  new=""
  while IFS= read -r ln; do
    if [ "${ln%%=*}" = "$var" ]; then ln="$var=$used"; fi
    new+="$ln"$'\n'
  done <<< "$pins"
  pins="${new%$'\n'}"
done <<< "$sources"
if ! lines_ok "$pins" '[A-Z][A-Z0-9_]*_IMAGE' 0; then
  echo "::error title=harness::the scanner image lines are not NAME_IMAGE=value; nothing is written"; exit 3
fi
app=""
if [ "${1:-}" != "--no-app" ]; then
  # APP_ROOT, APP_SOLUTION (relative to APP_ROOT), APP_GLOBAL_JSON, APP_INFRA_DIR from app.yml.
  app=$(python -P -m harnesslib app-env) || exit 3
  if ! lines_ok "$app" 'APP_ROOT|APP_SOLUTION|APP_GLOBAL_JSON|APP_INFRA_DIR' 4; then
    echo "::error title=harness::app-env did not print exactly APP_ROOT, APP_SOLUTION, APP_GLOBAL_JSON and APP_INFRA_DIR, one line each with no control character (.harness/app.yml); nothing is written"
    exit 3
  fi
fi
echo "$pins"
[ -z "$app" ] || echo "$app"
# The harness's own variables last, so no earlier line in $GITHUB_ENV can override them: the job's
# later steps take Python, the harness tree and the settings folder from these.
{
  echo "$pins"
  [ -z "$app" ] || echo "$app"
  echo "PYTHONSAFEPATH=1"
  echo "PYTHONNOUSERSITE=1"
  echo "PYTHONPATH=$HARNESS_HOME/lib"
  echo "HARNESS_HOME=$HARNESS_HOME"
  [ -z "${HARNESS_SETTINGS_DIR+x}" ] || echo "HARNESS_SETTINGS_DIR=$HARNESS_SETTINGS_DIR"
  [ -z "${HARNESS_CENTRAL+x}" ] || echo "HARNESS_CENTRAL=$HARNESS_CENTRAL"
  echo "HARNESS_REPO_ROOT=$GITHUB_WORKSPACE"
  echo "HARNESS_RESULTS_DIR=$GITHUB_WORKSPACE/harness-out/results"
} >> "$GITHUB_ENV"
