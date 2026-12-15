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
python -P -m pip install --disable-pip-version-check --no-deps --require-hashes -r "$HARNESS_HOME/requirements.txt"
mkdir -p "$GITHUB_WORKSPACE/harness-out/results" "$GITHUB_WORKSPACE/harness-out/archive"
{
  echo "PYTHONPATH=$HARNESS_HOME/lib"
  echo "HARNESS_REPO_ROOT=$GITHUB_WORKSPACE"
  echo "HARNESS_RESULTS_DIR=$GITHUB_WORKSPACE/harness-out/results"
} >> "$GITHUB_ENV"
export PYTHONPATH="$HARNESS_HOME/lib" HARNESS_REPO_ROOT="$GITHUB_WORKSPACE"
echo "Harness $(cat "$HARNESS_HOME/VERSION") from ${HARNESS_SOURCE_LABEL:-$HARNESS_HOME}; settings ${HARNESS_SETTINGS_DIR:-harness/config}"
# One env var per scanner image (GITLEAKS_IMAGE, SEMGREP_IMAGE, ...). Fails on a pin without a digest.
pins=$(python -P -m harnesslib image-pins) || exit 3
echo "$pins"
echo "$pins" >> "$GITHUB_ENV"
if [ "${1:-}" != "--no-app" ]; then
  # APP_ROOT, APP_SOLUTION (relative to APP_ROOT), APP_GLOBAL_JSON, APP_INFRA_DIR from app.yml.
  app=$(python -P -m harnesslib app-env) || exit 3
  echo "$app"
  echo "$app" >> "$GITHUB_ENV"
fi
