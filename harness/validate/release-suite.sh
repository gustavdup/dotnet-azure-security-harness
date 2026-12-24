#!/usr/bin/env bash
# The offline release tests (harness/docs/TESTING.md): T1 unit suites, T2 planted scenarios, T7 docs
# (docs_check.py, plus the Setup and usage guide's staleness and coverage tests), T8 the sentinel
# canaries (three known weakenings the sentinel must report, plus the sandbox's own tests).
# Nothing is pushed or posted; no GitHub or Azure call is made.
#
# usage: harness/validate/release-suite.sh [--quick] [--jobs N] [--out DIR] [--tier T1,T2,T7,T8]
#   --quick   T2 without the gate scenarios (no Docker; minutes instead of hours)
#   --jobs N  parallel gate scenario workers (default 1; 3 suits a laptop with 16 GB)
#   --out DIR logs and the summary (default: a new temporary folder)
#   --tier    run only these tiers (a --quick run leaves T8 out unless --tier names it)
# Needs: python 3.12 with harness/requirements-dev.txt installed (set PYTHON to pick it), git;
# for the full T2 also Docker (the scanner images and mcr.microsoft.com/dotnet/sdk:10.0); for T8 Linux
# with bubblewrap (user namespaces allowed) and Docker with the pinned scanner images.
# Set HARNESS_DOCS_DENYLIST to a names file kept outside the repo for the T7 names check; without it
# T7 fails (a --quick run skips only the names check and says "names NOT checked").
# Exit 0 only when every tier run passed.
set -uo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
PY=${PYTHON:-python3}
# An absolute interpreter path: the tiers run from other folders.
case "$PY" in */*) PY=$(cd "$(dirname "$PY")" && pwd)/$(basename "$PY") ;; *) PY=$(command -v "$PY") ;; esac
# T8 belongs to the Integrity add-on (harness/validate/sentinel): a core-only tree runs without it.
SENTINEL="$ROOT/harness/validate/sentinel"
QUICK=0; JOBS=1; OUT=""; TIERS="T1,T2,T7"; TIER_SET=0
[ -d "$SENTINEL" ] && TIERS="$TIERS,T8"
while [ $# -gt 0 ]; do
  case "$1" in
    --quick) QUICK=1 ;;
    --jobs) JOBS=$2; shift ;;
    --out) OUT=$2; shift ;;
    --tier) TIERS=$2; TIER_SET=1; shift ;;
    -h|--help) sed -n '2,15p' "$0"; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
  shift
done
OUT=${OUT:-$(mktemp -d "${TMPDIR:-/tmp}/harness-release-suite.XXXXXX")}
mkdir -p "$OUT"
want() { case ",$TIERS," in *",$1,"*) return 0 ;; *) return 1 ;; esac; }
declare -a SUMMARY=()
FAILED=0
record() {  # tier, status, detail
  SUMMARY+=("$(printf '%-3s %-5s %s' "$1" "$2" "$3")")
  [ "$2" = PASS ] || FAILED=1
}

if want T1; then
  echo "== T1 unit suites"
  t0=$SECONDS
  # As HX-SELFTEST runs them: none of the harness job variables in the environment.
  clean=(env -u PYTHONPATH -u HARNESS_REPO_ROOT -u HARNESS_RESULTS_DIR -u HARNESS_FINDINGS_DIR -u HARNESS_HOME
         -u HARNESS_SETTINGS_DIR -u HARNESS_CENTRAL -u HARNESS_CODE_SECURITY -u HARNESS_SECRET_PROTECTION)
  t1=PASS; detail=""
  for s in "harness:tests" "harness/github/advisory-watch:tests" "harness/github/repo-baseline:tests"; do
    dir=${s%%:*}; name=$(basename "$dir")
    (cd "$ROOT/$dir" && "${clean[@]}" "$PY" -m pytest -q -p no:cacheprovider tests) > "$OUT/t1-$name.log" 2>&1
    code=$?
    line=$(grep -E '(passed|failed|error)' "$OUT/t1-$name.log" | tail -1)
    detail+="$name: ${line:-no result}; "
    [ "$code" = 0 ] || t1=FAIL
  done
  record T1 "$t1" "${detail% }($((SECONDS - t0)) s)"
fi

if want T2; then
  echo "== T2 planted scenarios"
  t0=$SECONDS
  extra=(); [ "$QUICK" = 1 ] && extra+=(--quick)
  "$PY" "$ROOT/harness/validate/plants/run.py" --tree "$ROOT" --jobs "$JOBS" --work "$OUT/t2" \
    --report "$OUT/t2-summary.txt" ${extra[@]+"${extra[@]}"} | tee "$OUT/t2.log"
  code=${PIPESTATUS[0]}
  last=$(tail -1 "$OUT/t2-summary.txt" 2>/dev/null)
  [ "$QUICK" = 1 ] && last="$last (quick: gate scenarios not run)"
  [ "$code" = 0 ] && record T2 PASS "$last ($((SECONDS - t0)) s)" || record T2 FAIL "${last:-runner failed} ($((SECONDS - t0)) s)"
fi

if want T7; then
  echo "== T7 docs"
  t7extra=(); [ "$QUICK" = 1 ] && t7extra+=(--skip-names)
  "$PY" "$ROOT/harness/validate/docs_check.py" --root "$ROOT" ${t7extra[@]+"${t7extra[@]}"} | tee "$OUT/t7.log"
  code=${PIPESTATUS[0]}
  # The Setup and usage guide (3.4.0): index.html is what setup-guide/build.py makes from its sources
  # (staleness), and every item of the code inventory has a guide entry (coverage).
  "$PY" "$ROOT/harness/setup-guide/build.py" --check > "$OUT/t7-guide.log" 2>&1 || code=1
  (cd "$ROOT/harness" && "$PY" -m pytest -q -p no:cacheprovider tests/test_guide_coverage.py) >> "$OUT/t7-guide.log" 2>&1 || code=1
  guide=$(grep -E '(passed|failed|error)' "$OUT/t7-guide.log" | tail -1)
  [ "$code" = 0 ] && record T7 PASS "$(grep -v '^T7' "$OUT/t7.log" | grep -E '^[a-z]' | tr -s ' ' | paste -sd ';' -); guide: ${guide:-no result}" \
                  || record T7 FAIL "see $OUT/t7.log and $OUT/t7-guide.log"
fi

if want T8 && { [ "$QUICK" = 0 ] || [ "$TIER_SET" = 1 ]; }; then
  echo "== T8 sentinel canaries"
  t0=$SECONDS
  if [ ! -d "$SENTINEL" ]; then
    record T8 FAIL "the Integrity add-on is not installed here (no harness/validate/sentinel)"
  else
  "$PY" "$SENTINEL/canaries/run_canaries.py" --code "$ROOT" --work "$OUT/t8" | tee "$OUT/t8.log"
  code=${PIPESTATUS[0]}
  (cd "$SENTINEL" && "$PY" -m pytest -q -p no:cacheprovider tests) > "$OUT/t8-sandbox.log" 2>&1 || code=1
  sandbox=$(grep -E '(passed|failed|error|skipped)' "$OUT/t8-sandbox.log" | tail -1)
  case "$code" in
    0) record T8 PASS "$(tail -1 "$OUT/t8.log"); sandbox: ${sandbox:-no result} ($((SECONDS - t0)) s)" ;;
    2) record T8 FAIL "not run here: $(tail -1 "$OUT/t8.log") (T8 needs Linux, bubblewrap and Docker)" ;;
    *) record T8 FAIL "see $OUT/t8.log and $OUT/t8-sandbox.log" ;;
  esac
  fi
fi

{
  echo
  echo "Release suite on $(git -C "$ROOT" rev-parse --short HEAD 2>/dev/null || echo 'a copied tree') ($(date -u +%Y-%m-%dT%H:%MZ))"
  printf '%s\n' "${SUMMARY[@]}"
  [ "$QUICK" = 1 ] && echo "QUICK run: not a release pass (run without --quick before a release)"
  echo "Overall: $([ "$FAILED" = 0 ] && echo PASS || echo FAIL). Logs: $OUT"
} | tee "$OUT/summary.txt"
[ "$FAILED" = 0 ] || exit 1
