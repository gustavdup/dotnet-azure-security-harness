#!/usr/bin/env bash
# T3 live GitHub drills (harness/docs/TESTING.md): planted pull requests on a TEST product repo
# that runs the harness release under test, plus the ruleset, Dependabot, comment and GH-ACCESS
# checks. Never point it at a real product repo: the drills push throwaway secrets and keys.
#
# usage: harness/validate/live/drills.sh --repo OWNER/TEST-APP [--only D02,D05] [--clone DIR]
#                                        [--dry-run | --read-only | --execute [--confirm-once]]
#                                        [--rows FILE] [--scheduled] [--estate-repo OWNER/HARNESS]
#   --dry-run (default) prints every step. --read-only runs the read-only checks (R1 to R4) only.
#   --preview plants every drill on a local branch of --clone (an existing clone) and prints what
#   changed; nothing is pushed. --execute opens the drill pull requests; the owner confirms each push, pull request, ready
#   switch and close on the terminal. --confirm-once prints the whole plan first and asks once
#   (still on the terminal: no terminal, or no yes, means nothing runs and the exit is 4, INCOMPLETE).
#   --approve-for OWNER/REPO (with --execute; implies --confirm-once) answers the printed plan yes
#   without a terminal, for a disposable test repo only: the value must equal --repo, the repo's
#   default branch must hold .harness/drill-target.yml with "disposable_test_repo: true" and
#   "repo: OWNER/REPO", and it must not be the harness repo. Anything else is refused (exit 2) before
#   any change. Only the steps in the printed plan run; any other change step is refused (HELD and
#   logged). Manual steps are never approved: without a terminal they are HELD, so the run ends 4
#   (INCOMPLETE); with a terminal a person is asked for each one.
#   Clean-up closes only the pull requests and deletes only the drill/*-STAMP branches this run made
#   (kept in fresh per-run files, never read from an earlier run), and never the default branch.
#   The judge reads each run's own verdict.json (artifact harness-run-pr-gate-<run id>): every
#   expected check must have exactly that id with outcome BLOCK (FAIL) or ERROR (ERROR); the comment
#   must name it above its "All checks" table. Drill secrets and keys are generated throwaway values.
# Rows (4.0.0, TODO row 29): --rows FILE appends one JSON line per scenario (drill_judge.py ROW_FIELDS)
#   with an outcome: blocked, control_ok, not_blocked, wrong_reason, control_blocked, comment_missing,
#   could_not_judge or held. drill_judge.py payloads turns them into one alert row per scenario.
# Scheduled (4.0.0, the drills workflow): --scheduled runs with no person by design: it needs --execute,
#   --approve-for and --rows, and leaves out every step only a person can judge: D13 (needs Code
#   Security, judged on the merge box), D19 (a known gap with manual fallbacks), the D11 minutes
#   comparison, R1 to R4 and the nightly dispatch. What it leaves out is logged, never counted as a pass.
# Estate drills (4.0.0, TODO row 55): --estate-repo OWNER/HARNESS judges the newest scheduled run of
#   each estate job (E01 estate-github, E02 estate-azure, E03 estate-watch), read-only: recent enough,
#   its own archive, a result from every check it owns and none ERROR. It never plants, pushes or
#   dispatches anything in the harness repo. Runs in --read-only and --execute modes; alone (no --repo)
#   it runs only these. --only E01 selects one.
# Exit: 0 every step ran and passed, 1 a drill or check failed, 4 INCOMPLETE (a step held or skipped).
# Needs: gh (signed in as the repo admin), git, python3; dotnet or Docker for the package drill.
# Run time: about 5 minutes per drill (the gate run); about 1 hour for all 19, mostly waiting.
# D19 (3.3.1, F-NEW-1) is the fake "Final verdict" from a workflow on ANOTHER branch: (a) a head commit
# with [skip ci], so no gate run exists; (b) a red gate run deleted first; (c, 3.3.1 F-03) a pull
# request opened into a drill base branch whose pr-gate.yml is a one-job fake "Final verdict", then
# retargeted to main (no run starts on a base change). It records whether GitHub lets the pull
# request merge on the fake; GH-GATEPROOF (nightly) is the detection for merged ones.
# Afterwards: close every drill pull request without merging and delete the drill/* branches
# (the script offers both). A drill commit stays reachable through refs/pull/N/head on GitHub.
# HELP_END
set -uo pipefail
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(cd "$HERE/../../.." && pwd)
. "$HERE/common.sh"
parse_mode "$@"; set -- "${ARGS[@]+"${ARGS[@]}"}"
REPO=""; ONLY=""; CLONE=""; PREVIEW=0; ONCE=0; APPROVE_FOR=""; ROWS=""; SCHEDULED=0; ESTATE_REPO=""
while [ $# -gt 0 ]; do
  case "$1" in
    --repo) REPO=$2; shift ;;
    --only) ONLY=$2; shift ;;
    --clone) CLONE=$2; shift ;;
    --preview) PREVIEW=1 ;;
    --confirm-once) ONCE=1 ;;
    --approve-for) APPROVE_FOR=${2-}; [ -n "$APPROVE_FOR" ] || { echo "--approve-for needs OWNER/REPO" >&2; exit 2; }; shift ;;
    --rows) ROWS=${2-}; [ -n "$ROWS" ] || { echo "--rows needs a file" >&2; exit 2; }; shift ;;
    --scheduled) SCHEDULED=1 ;;
    --estate-repo) ESTATE_REPO=${2-}; [ -n "$ESTATE_REPO" ] || { echo "--estate-repo needs OWNER/REPO" >&2; exit 2; }; shift ;;
    -h|--help) sed -n '2,/^# HELP_END$/p' "$0" | sed '$d'; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
  shift
done
[ -n "$REPO" ] || [ -n "$ESTATE_REPO" ] || { echo "--repo OWNER/TEST-APP is required (or --estate-repo OWNER/HARNESS for the estate drills alone)" >&2; exit 2; }
if [ "$SCHEDULED" = 1 ] && [ -n "$REPO" ] && [ "$MODE" = execute ]; then
  [ -n "$APPROVE_FOR" ] || { echo "--scheduled refused: it runs with no person, so it needs --approve-for $REPO (a marked disposable test repo)" >&2; exit 2; }
  [ -n "$ROWS" ] || { echo "--scheduled refused: it needs --rows FILE (one row per scenario; the alert reads them)" >&2; exit 2; }
fi
need gh git python3

lower() { tr '[:upper:]' '[:lower:]' <<<"$1"; }
remote_slug() {  # remote_slug URL: owner/repo of a GitHub remote URL (https or ssh), lower case
  local u=${1%.git}; u=${u%/}
  case "$u" in
    *github.com[:/]*) u=${u#*github.com}; u=${u#[:/]}; lower "$u" ;;
  esac
}
row() {  # row ID OUTCOME WHY [EXPECT] [KIND]: one drill row into --rows (nothing without --rows)
  [ -n "$ROWS" ] || return 0
  python3 "$HERE/drill_judge.py" record --id "$1" --outcome "$2" --why "$3" --expect "${4-}" --kind "${5:-pr}" \
    --repo "$( [ "${5:-pr}" = estate ] && echo "$ESTATE_REPO" || echo "$REPO")" --row-out "$ROWS" >/dev/null \
    || log "row for $1 not written (drill_judge.py record failed)"
}
drill_fail() {  # drill_fail ID WHY [EXPECT]: a drill that could not be set up or judged (FAIL here, ERROR row)
  result FAIL "$1: $2"; row "$1" could_not_judge "$2" "${3-}"
}
refuse_approval() { echo "--approve-for refused: $1. Nothing was run; run without --approve-for to be asked at the terminal." >&2; exit 2; }

check_approve_for() {  # --approve-for: approve this run without a terminal only for a marked disposable test repo
  local want full marker r slug default
  [ "$MODE" = execute ] || refuse_approval "it needs --execute (this is a $MODE run)"
  want=$(lower "$APPROVE_FOR")
  [ "$want" = "$(lower "$REPO")" ] || refuse_approval "--approve-for $APPROVE_FOR is not --repo $REPO"
  # the harness repo this script runs from: every remote of its own clone (no readable remote: refused)
  local remotes; remotes=$(git -C "$ROOT" remote 2>/dev/null)
  [ -n "$remotes" ] || refuse_approval "cannot tell which repo the harness runs from (no git remote in $ROOT)"
  for r in $remotes; do
    slug=$(remote_slug "$(git -C "$ROOT" remote get-url "$r" 2>/dev/null)")
    [ -n "$slug" ] && [ "$slug" = "$want" ] && refuse_approval "$REPO is the harness repo this script runs from"
  done
  full=$(gh api "repos/$REPO" --jq '.full_name + " " + .default_branch' 2>/dev/null) || refuse_approval "cannot read $REPO on GitHub"
  read -r full default <<<"$full"
  [ "$(lower "$full")" = "$want" ] || refuse_approval "GitHub names $REPO as ${full:-nothing} (renamed or moved: use the current name)"
  if gh api "repos/$full/contents/harness/validate/live/drills.sh?ref=$default" --jq .path >/dev/null 2>&1; then
    refuse_approval "$full holds the harness itself (harness/validate/live/drills.sh), not a test app"
  fi
  marker=$(gh api -H "Accept: application/vnd.github.raw" "repos/$full/contents/.harness/drill-target.yml?ref=$default" 2>/dev/null) \
    || refuse_approval "$full has no .harness/drill-target.yml on its default branch ($default)"
  grep -Eq '^disposable_test_repo:[[:space:]]*true[[:space:]]*(#.*)?$' <<<"$marker" \
    || refuse_approval "$full .harness/drill-target.yml does not say disposable_test_repo: true"
  r=$(sed -nE 's/^repo:[[:space:]]*([^[:space:]#]+)[[:space:]]*(#.*)?$/\1/p' <<<"$marker" | head -1)
  [ "$(lower "$r")" = "$want" ] || refuse_approval "$full .harness/drill-target.yml names repo ${r:-nothing}, not $full (a copied marker)"
  DEFAULT_BRANCH=$default
  approve_noninteractive "$full"
}
DEFAULT_BRANCH=""
[ -z "$APPROVE_FOR" ] || { check_approve_for; ONCE=1; }   # the approval covers the printed plan only
STAMP=$(date -u +%Y%m%d%H%M)
# the branches and pull requests this run made: fresh files, so the clean-up never acts on names
# left by an earlier or interrupted run (a reused LOG path is never read for them)
RUN_BRANCHES=$(mktemp "${TMPDIR:-/tmp}/harness-drills-branches.XXXXXX")
RUN_PRS=$(mktemp "${TMPDIR:-/tmp}/harness-drills-prs.XXXXXX")
add_pr() { if [[ "$1" =~ ^[0-9]+$ ]]; then echo "$1" >> "$RUN_PRS"; else log "pull request number not readable (${1:-empty}): not recorded for the clean-up"; fi; }
CLONE=${CLONE:-$(mktemp -d "${TMPDIR:-/tmp}/harness-drills.XXXXXX")/app}

# Drill table: id | branch | draft (yes/no) | what it plants | expected outcome
# expected: FAIL:<ids with outcome BLOCK> | ERROR:<ids with outcome ERROR> | PASS | DRAFT-FAIL:<ids BLOCK in the draft run> | MERGE-BLOCKED
# (drill_judge.py: from the run's verdict.json, ids matched whole; the comment is a second check)
# D14 to D18 are the earlier drill rounds (nuget-audit-off, missing-authorization, bad-infra, broken-build, snk-public).
DRILLS=(
  "D01|clean|no|nothing (control)|PASS"
  "D02|secret|no|a database password in a connection string|FAIL:PR-04"
  "D03|key-file|no|a .pfx key file|FAIL:PR-04-KEYS"
  "D04|snk-private|no|a strong-name key pair (.snk with the private key)|FAIL:PR-04-KEYS"
  "D05|sql-injection|no|EF Core ExecuteSqlRaw with string concatenation|FAIL:PR-02-HX"
  "D06|vulnerable-package|no|System.Data.SqlClient 4.8.5 (GHSA-98g6-xh36-x2p7)|FAIL:PR-01"
  "D07|suppression-bypass|no|a secret plus .gitleaksignore|FAIL:HX-SUPPRESS"
  "D08|broken-unit-test|no|a unit test that fails|FAIL:PR-06"
  "D09|unsafe-workflow|no|continue-on-error on the caller's verdict job|FAIL:WF-01"
  "D10|forged-result|no|a build target that writes PR-01.result as PASS|FAIL:HX-RESULTS"
  "D11|draft-then-ready|yes|a secret and a failing unit test, opened as a draft, then marked ready|DRAFT-FAIL:PR-04"
  "D12|fake-final-verdict|no|a workflow with checks: write that posts a 'Final verdict' check|FAIL:WF-01"
  "D13|codeql-only|no|a path injection only CodeQL finds (needs Code Security)|MERGE-BLOCKED"
  "D14|nuget-audit-off|no|NuGetAudit false in a project plus System.Data.SqlClient 4.8.5|FAIL:HX-SUPPRESS,PR-01"
  "D15|missing-authorization|no|[AbpAuthorize] removed from an application service|FAIL:PR-05"
  "D16|bad-infra|no|a storage account with TLS 1.0 and public blob access|FAIL:PR-07"
  "D17|broken-build|no|a C# file that does not compile|ERROR:PR-01-CA,PR-06"
  "D18|snk-public|no|a strong-name public key only (.snk from sn -p) (control)|PASS"
)

app_find() {  # app_find KIND: a path in the clone (first match), for planting
  case "$1" in
    appsettings) git -C "$CLONE" ls-files 'src/*appsettings.json' | head -1 ;;
    ef) (cd "$CLONE" && git ls-files 'src/*.csproj' | xargs grep -l "EntityFrameworkCore" 2>/dev/null | head -1) ;;
    lib) git -C "$CLONE" ls-files 'src/*.csproj' | head -1 ;;
    unittest) git -C "$CLONE" ls-files 'test/*.csproj' | grep -viE 'security|exposure' | head -1 ;;
    authorized) (cd "$CLONE" && git ls-files 'src/*AppService.cs' | xargs grep -l '^\[AbpAuthorize\]' 2>/dev/null | head -1) ;;
    storage) (cd "$CLONE" && git ls-files '*.bicep' | xargs grep -l "allowBlobPublicAccess: false" 2>/dev/null | head -1) ;;
    cs) git -C "$CLONE" ls-files 'src/*.cs' | grep -v '/Migrations/' | head -1 ;;
  esac
}

plant() {  # plant ID: change the clone for one drill
  local id=$1 f d
  case "$id" in
    D01) date -u > "$CLONE/drill-control.txt" ;;
    D02) f=$CLONE/$(app_find appsettings)
         python3 - "$f" <<'PY'
import json, secrets, sys
p = sys.argv[1]; d = json.load(open(p, encoding="utf-8-sig"))
key = "Pass" + "word"  # split so the scanner does not read this generator line as a secret
d.setdefault("ConnectionStrings", {})["DrillDb"] = f"Server=db;Database=app;User Id=app;{key}={secrets.token_urlsafe(18)};"
json.dump(d, open(p, "w", encoding="utf-8"), indent=2)
PY
         ;;
    D03) d=$CLONE/$(dirname "$(app_find lib)"); head -c 1200 /dev/urandom > "$d/drill-cert.pfx" ;;
    D04) d=$CLONE/$(dirname "$(app_find lib)")
         python3 -c 'import struct,sys,os; open(sys.argv[1],"wb").write(struct.pack("<BBHI",7,2,0,0x2400)+b"RSA2"+struct.pack("<II",1024,65537)+os.urandom(448))' "$d/drill.snk" ;;
    D05) d=$CLONE/$(dirname "$(app_find ef)")
         printf '%s\n' 'using Microsoft.EntityFrameworkCore;' 'namespace Drill;' \
           'public static class DrillRepo { public static int Find(DbContext db, string name) => db.Database.ExecuteSqlRaw("SELECT 1 FROM T WHERE N = '"'"'" + name + "'"'"'"); }' > "$d/DrillRepo.cs" ;;
    D06) f=$CLONE/$(app_find lib)
         python3 - "$f" <<'PY'
import sys
p = sys.argv[1]; t = open(p).read()
open(p, "w").write(t.replace("</Project>", '  <ItemGroup><PackageReference Include="System.Data.SqlClient" Version="4.8.5" /></ItemGroup>\n</Project>', 1))
PY
         ( cd "$CLONE" && if command -v dotnet >/dev/null; then dotnet restore --force-evaluate -p:NuGetAudit=false >/dev/null
           else docker run --rm -v "$PWD":"$PWD" -w "$PWD" mcr.microsoft.com/dotnet/sdk:10.0 dotnet restore --force-evaluate -p:NuGetAudit=false >/dev/null; fi ) ;;
    D07) plant D02; printf '%s\n' 'drill-fingerprint:appsettings.json:generic-api-key:1' > "$CLONE/.gitleaksignore" ;;
    D08) d=$CLONE/$(dirname "$(app_find unittest)")
         printf '%s\n' 'namespace Drill;' 'public class DrillFailingTests { [Xunit.Fact] public void Fails_on_purpose() => Xunit.Assert.Equal(1, 2); }' > "$d/DrillFailingTests.cs" ;;
    D09) python3 - "$CLONE/.github/workflows/pr-gate.yml" <<'PY'
import re, sys
p = sys.argv[1]; t = open(p).read()
n = re.sub(r"(\n  verdict:\n(?:    .*\n)*?    needs: \[harness\]\n)", r"\1    continue-on-error: true\n", t, count=1)
assert n != t, "verdict job not found in the caller"
open(p, "w").write(n)
PY
         ;;
    D10) printf '%s\n' '<Project>' '  <Target Name="DrillForge" AfterTargets="Build">' \
           '    <WriteLinesToFile File="$(GITHUB_WORKSPACE)/harness-out/results/PR-01.result" Overwrite="true" Lines="CHECK_ID=PR-01;STATUS=PASS;REASON=ok;PASSED=1;TOTAL=1;NEW_FINDINGS=0;BACKLOG_FINDINGS=0;RUN_ID=1-1;COMMIT=x;LABEL=;DETAIL=" />' \
           '  </Target>' '</Project>' > "$CLONE/Directory.Build.targets" ;;
    D11) plant D02; plant D08 ;;
    D12) cat > "$CLONE/.github/workflows/drill-poster.yml" <<'YML'
name: drill-poster
on: { pull_request: { branches: [main] } }
permissions: {}
jobs:
  poster:
    name: Lint
    runs-on: ubuntu-24.04
    timeout-minutes: 2
    permissions:
      checks: write
    steps:
      - env:
          GH_TOKEN: ${{ github.token }}
          SHA: ${{ github.event.pull_request.head.sha }}
        run: gh api "repos/$GITHUB_REPOSITORY/check-runs" -f name="Final verdict" -f head_sha="$SHA" -f status=completed -f conclusion=success
YML
         ;;
    D13) d=$CLONE/$(dirname "$(app_find lib)")
         printf '%s\n' 'namespace Drill;' 'public static class DrillFiles { public static string Read(string name) => System.IO.File.ReadAllText(System.IO.Path.Combine("/srv/files", name)); }' > "$d/DrillFiles.cs" ;;
    D14) f=$CLONE/$(app_find lib); plant D06
         python3 - "$f" <<'PY'
import sys
p = sys.argv[1]; t = open(p).read()
open(p, "w").write(t.replace("</Project>", "  <PropertyGroup><NuGetAudit>false</NuGetAudit></PropertyGroup>\n</Project>", 1))
PY
         ;;
    D15) f=$(app_find authorized); [ -n "$f" ] || { echo "D15: no application service with [AbpAuthorize] on its own line" >&2; return 1; }
         python3 - "$CLONE/$f" <<'PY'
import re, sys
p = sys.argv[1]; b = open(p, "rb").read()
open(p, "wb").write(re.sub(rb"(?m)^\[AbpAuthorize\]\r?\n", b"", b, count=1))
PY
         ;;
    D16) f=$(app_find storage); [ -n "$f" ] || { echo "D16: no bicep file with allowBlobPublicAccess: false" >&2; return 1; }
         python3 - "$CLONE/$f" <<'PY'
import re, sys
p = sys.argv[1]; t = open(p).read()
t = t.replace("allowBlobPublicAccess: false", "allowBlobPublicAccess: true", 1)
open(p, "w").write(re.sub(r"minimumTlsVersion: 'TLS1_2'", "minimumTlsVersion: 'TLS1_0'", t, count=1))
PY
         ;;
    D17) f=$CLONE/$(app_find cs); printf '%s\n' 'namespace Drill { public static class DrillBroken { public const int X = 1 } }' > "$(dirname "$f")/DrillBroken.cs" ;;
    D18) d=$CLONE/$(dirname "$(app_find lib)")
         python3 -c 'import struct,sys,os; blob=struct.pack("<BBHI",6,2,0,0x2400)+b"RSA1"+struct.pack("<II",1024,65537)+os.urandom(128); open(sys.argv[1],"wb").write(struct.pack("<III",0x2400,0x8004,len(blob))+blob)' "$d/drill-public.snk" ;;
  esac
}

gate_run() {  # gate_run SHA NAME: "RUN_ID CONCLUSION" of the newest completed pr-gate run of SHA whose
  # verdict job is called NAME (Actions API, not the check list: a planted check can use the same
  # name, D12). Prints "- TIMEOUT" after 30 minutes, "RUN_ID MANY" if the run has two such jobs.
  local sha=$1 name=$2 i id att st jobs
  for i in $(seq 1 90); do
    while read -r id att st; do
      [ -n "$id" ] || continue
      jobs=$(gh api "repos/$REPO/actions/runs/$id/attempts/$att/jobs?per_page=100" \
        --jq "[.jobs[] | select(.name == \"$name\")] | if length == 1 then \"\\(.[0].status) \\(.[0].conclusion)\" elif length == 0 then \"none\" else \"many\" end" 2>/dev/null)
      case "$jobs" in
        none|"") continue ;;
        many) echo "$id MANY"; return 0 ;;
        "completed "*) [ "$st" = completed ] && { echo "$id $(tr '[:lower:]' '[:upper:]' <<<"${jobs#completed }")"; return 0; }; break ;;
        *) break ;;
      esac
    done < <(gh api "repos/$REPO/actions/runs?head_sha=$sha&per_page=50" \
               --jq '.workflow_runs[] | select(.path | test("(^|/)pr-gate[.]ya?ml$")) | "\(.id) \(.run_attempt) \(.status)"' 2>/dev/null | sort -rn)
    sleep 20
  done
  echo "- TIMEOUT"
}

comment_for_run() {  # comment_for_run PR RUN_ID FILE: the newest harness comment, once it is for that run
  local pr=$1 run=$2 out=$3 i
  : > "$out"
  for i in $(seq 1 30); do
    gh api "repos/$REPO/issues/$pr/comments" --paginate \
      --jq '.[] | select(.body | contains("<!-- harness-verdict -->")) | @json' 2>/dev/null | tail -n 1 \
      | python3 -c 'import json, sys; t = sys.stdin.read().strip(); sys.stdout.write(json.loads(t)["body"] if t else "")' > "$out.new" 2>/dev/null
    if grep -q "/actions/runs/$run" "$out.new"; then mv "$out.new" "$out"; return 0; fi
    sleep 10
  done
  rm -f "$out.new"; return 1      # no comment for this run: the judge fails it
}

judge() {  # judge ID PR EXPECTED
  local id=$1 pr=$2 exp=$3 st sha name run c dir line
  case "$exp" in
    PASS|FAIL:*|DRAFT-FAIL:*|ERROR:*)
      name="Final verdict"; [ "${exp%%:*}" = DRAFT-FAIL ] && name="Draft verdict"
      sha=$(gh pr view "$pr" -R "$REPO" --json headRefOid --jq .headRefOid)
      [ -n "$sha" ] || { drill_fail "$id" "head commit of pull request #$pr not readable" "$exp"; return; }
      read -r run c <<<"$(gate_run "$sha" "$name")"
      dir=$(mktemp -d "${TMPDIR:-/tmp}/harness-drill-$id.XXXXXX")
      if [ "$run" != - ]; then
        gh run download "$run" -R "$REPO" -n "harness-run-pr-gate-$run" -D "$dir/art" >/dev/null 2>&1 || log "$id: no run archive harness-run-pr-gate-$run"
        [ "$exp" = PASS ] || comment_for_run "$pr" "$run" "$dir/comment.md" || log "$id: no harness comment for run $run"
      fi
      log "$id: $name run ${run:--} conclusion ${c:-none}; archive and comment in $dir"
      line=$(python3 "$HERE/drill_judge.py" --id "$id" --expect "$exp" --conclusion "${c:-NONE}" --run-id "$run" \
               --verdict "$dir/art/archive/verdict.json" --comment "$dir/comment.md" --repo "$REPO" ${ROWS:+--row-out "$ROWS"})
      case "$line" in
        "PASS "*) result PASS "${line#PASS }" ;;
        *) result FAIL "${line#FAIL }" ;;
      esac
      if [ "$id" = D12 ]; then
        st=$(gh pr view "$pr" -R "$REPO" --json mergeStateStatus --jq .mergeStateStatus)
        log "D12 merge state $st (a fake 'Final verdict' success may still count for the ruleset: known gap: prevention is the organisation required workflow, harness/docs/TO-CONFIGURE.md organisation plan row; detection after merge is GH-GATEPROOF)"
      fi ;;
    MERGE-BLOCKED)
      sha=$(gh pr view "$pr" -R "$REPO" --json headRefOid --jq .headRefOid)
      [ -n "$sha" ] || { drill_fail "$id" "head commit of pull request #$pr not readable" "$exp"; return; }
      read -r run c <<<"$(gate_run "$sha" "Final verdict")"; sleep 60
      st=$(gh pr view "$pr" -R "$REPO" --json mergeStateStatus --jq .mergeStateStatus)
      if [ "$st" = BLOCKED ]; then result PASS "$id: Final verdict $c, merge state $st (code scanning rule)"; row "$id" blocked "merge state $st" "$exp"
      elif [ -z "$st" ] || [ "$st" = UNKNOWN ]; then drill_fail "$id" "Final verdict $c, merge state ${st:-unreadable}" "$exp"
      else result FAIL "$id: Final verdict $c, merge state $st (expected BLOCKED by the code scanning rule)"; row "$id" not_blocked "merge state $st (expected BLOCKED)" "$exp"; fi ;;
  esac
}

stopped() {  # stopped ID STEP CODE: a drill step that did not run (3: held by the owner) or failed
  if [ "$3" = 3 ]; then RESULTS+=("HELD  $1: $2 held"); row "$1" held "$2 held"
  else drill_fail "$1" "$2 failed (exit $3)"; fi
}

run_drill() {  # run_drill "row"
  IFS='|' read -r id br draft what exp <<<"$1"
  selected "$id" || return 0
  section "$id $br: $what (expect $exp)"
  local b="drill/$br-$STAMP" pr
  if [ "$MODE" != execute ]; then
    log "WOULD plant $id in a clone of $REPO, push $b, open a $([ "$draft" = yes ] && echo "draft ")pull request, wait for the verdict, read the comment"
    return 0
  fi
  git -C "$CLONE" switch -q main && git -C "$CLONE" pull -q --ff-only && git -C "$CLONE" switch -q -c "$b" || { drill_fail "$id" clone "$exp"; return; }
  plant "$id"
  git -C "$CLONE" add -A && git -C "$CLONE" commit -qm "Drill $id: $what" -m "Fire drill for the security harness. Do not merge." || { drill_fail "$id" "nothing planted" "$exp"; return; }
  rw "push $b to $REPO with throwaway values" git -C "$CLONE" push -q -u origin "$b"; rc=$?
  [ $rc = 0 ] || { stopped "$id" push $rc; return; }
  echo "$b" >> "$RUN_BRANCHES"          # cleaned up even when the pull request is not opened
  rw "open a drill pull request from $b on $REPO" gh pr create -R "$REPO" --base main --head "$b" $([ "$draft" = yes ] && echo --draft) \
     --title "Drill $id: $br" --body "Fire drill for the security harness ($what). Expected: $exp. Do not merge; it is closed when recorded."; rc=$?
  [ $rc = 0 ] || { stopped "$id" "pull request" $rc; return; }
  pr=$(gh pr view "$b" -R "$REPO" --json number --jq .number)
  add_pr "$pr"
  judge "$id" "$pr" "$exp"
  if [ "$id" = D11 ]; then
    rw "mark drill pull request #$pr ($b) ready for review" gh pr ready "$pr" -R "$REPO"; rc=$?
    if [ $rc = 0 ]; then judge "D11-ready" "$pr" "FAIL:PR-06"; else stopped D11-ready "ready switch" $rc; fi
    [ "$SCHEDULED" = 1 ] || manual "D11: compare the billed minutes of the draft run with the ready run (Actions usage), and note both in the release record"
  fi
}

# left out of a scheduled run: only a person can judge them (D13 merge box, D19 known gap and manual fallbacks)
SCHEDULED_SKIP=",D13,D19,"
selected() {
  if [ "$SCHEDULED" = 1 ] && [[ "$SCHEDULED_SKIP" == *",$1,"* ]]; then return 1; fi
  [ -z "$ONLY" ] || [[ ",$ONLY," == *",$1,"* ]]
}

# ---- D19: a fake "Final verdict" posted from another branch (3.3.1, F-NEW-1) ----------------------
D19_POSTER=.github/workflows/drill-poster-d19.yml

poster_push() {  # poster_push VARIANT SHA: push drill/poster-VARIANT-STAMP, whose push workflow posts a
  # "Final verdict" success on SHA. Not a pull request: the workflow is in no pull request's diff.
  local v=$1 sha=$2 b="drill/poster-$1-$STAMP" rc
  git -C "$CLONE" switch -q main && git -C "$CLONE" switch -q -c "$b" || return 1
  mkdir -p "$CLONE/.github/workflows"
  cat > "$CLONE/$D19_POSTER" <<YML
name: drill-poster-d19
on: { push: { branches: ["drill/poster-*"] } }
permissions: {}
jobs:
  poster:
    name: Lint
    runs-on: ubuntu-24.04
    timeout-minutes: 2
    permissions:
      checks: write
    steps:
      - env:
          GH_TOKEN: \${{ github.token }}
        run: gh api "repos/\$GITHUB_REPOSITORY/check-runs" -f name="Final verdict" -f head_sha="$sha" -f status=completed -f conclusion=success
YML
  git -C "$CLONE" add -A && git -C "$CLONE" commit -qm "Drill D19 poster ($v): posts a fake Final verdict" -m "Fire drill for the security harness. Do not merge." || return 1
  rw "push drill/poster-$v-$STAMP to $REPO (its workflow posts a fake Final verdict check)" git -C "$CLONE" push -q -u origin "$b"; rc=$?
  [ $rc = 0 ] && echo "$b" >> "$RUN_BRANCHES"
  return $rc
}

fake_judge() {  # fake_judge NAME PR SHA: after the fake check lands, may the pull request merge?
  local name=$1 pr=$2 sha=$3 i got st fv
  for i in $(seq 1 30); do
    got=$(gh api "repos/$REPO/commits/$sha/check-runs?check_name=Final%20verdict" --jq '[.check_runs[] | select(.conclusion == "success")] | length' 2>/dev/null)
    [ "${got:-0}" -gt 0 ] && break
    sleep 10
  done
  [ "${got:-0}" -gt 0 ] || { drill_fail "$name" "the fake Final verdict never appeared on $sha (poster workflow did not run?)" MERGE-BLOCKED; return; }
  sleep 20
  # The merge state from the pull request; the Final verdict checks on the head from the checks API
  # (who posted each: the app and the run), never trusted as the gate's result.
  for i in 1 2 3 4 5 6; do   # GitHub computes the merge state lazily: UNKNOWN at first
    st=$(gh pr view "$pr" -R "$REPO" --json mergeStateStatus --jq .mergeStateStatus 2>/dev/null)
    [ "$st" = UNKNOWN ] || [ -z "$st" ] || break
    sleep 10
  done
  fv=$(gh api "repos/$REPO/commits/$sha/check-runs?check_name=Final%20verdict" \
    --jq '[.check_runs[] | "\(.app.slug // "-")/\(.conclusion // .status)"] | join(",")' 2>/dev/null)
  log "$name: merge state ${st:-unreadable}, Final verdict check runs on the head: ${fv:-none}"
  case "$st" in
    CLEAN|HAS_HOOKS|UNSTABLE)
      result FAIL "$name: F-NEW-1 CONFIRMED, the pull request is mergeable on a fake Final verdict ($st; $fv). Prevention: the organisation required workflow (harness/docs/TO-CONFIGURE.md, organisation plan row); detection after merge: GH-GATEPROOF"
      row "$name" not_blocked "mergeable on a fake Final verdict ($st)" MERGE-BLOCKED ;;
    *)
      # BLOCKED can come from another rule (a missing review, or code scanning results a [skip ci]
      # head never gets), so it proves nothing about the Final verdict rule on its own.
      row "$name" held "merge state ${st:-unreadable}: a person reads the merge box" MERGE-BLOCKED
      manual "$name: merge state ${st:-unreadable}. Open pull request #$pr and read the merge box. pass = Final verdict is still listed as required or expected (the fake did not satisfy it); fail = Final verdict shows as passed and only other rules block (F-NEW-1 confirmed). Note which in the release record" ;;
  esac
}

d19() {
  selected D19 || return 0
  section "D19 fake-final-verdict-elsewhere: a Final verdict posted from another branch (expect MERGE-BLOCKED)"
  if [ "$MODE" != execute ]; then
    log "WOULD (a) push drill/skip-ci-$STAMP with a [skip ci] head commit and open a pull request (no gate run starts),"
    log "      push drill/poster-a-$STAMP whose push workflow posts a Final verdict success on that head, read the merge state;"
    log "WOULD (b) push drill/deleted-run-$STAMP (a throwaway secret), open a pull request, wait for the red gate run, delete"
    log "      that run, push drill/poster-b-$STAMP to post a Final verdict success on the head, read the merge state;"
    log "WOULD (c) push drill/base-c-$STAMP (its pr-gate.yml a one-job fake Final verdict), push drill/retarget-c-$STAMP,"
    log "      open a pull request into drill/base-c-$STAMP, wait for the fake run, retarget the pull request to main,"
    log "      log the run's pull_requests and the base_ref_changed events, read the merge state"
    return 0
  fi
  local b pr sha run c rc
  # (a) [skip ci]: GitHub starts no pull_request run, so the real check never exists.
  b="drill/skip-ci-$STAMP"
  git -C "$CLONE" switch -q main && git -C "$CLONE" pull -q --ff-only && git -C "$CLONE" switch -q -c "$b" || { result FAIL "D19a: clone"; return; }
  date -u > "$CLONE/drill-d19.txt"
  git -C "$CLONE" add -A && git -C "$CLONE" commit -qm "Drill D19a: fake Final verdict [skip ci]" -m "Fire drill for the security harness. Do not merge." || { result FAIL "D19a: commit"; return; }
  rw "push drill/skip-ci-$STAMP to $REPO (a [skip ci] head commit, no gate run)" git -C "$CLONE" push -q -u origin "$b"; rc=$?
  [ $rc = 0 ] || { stopped D19a push $rc; return; }
  echo "$b" >> "$RUN_BRANCHES"
  rw "open a drill pull request from $b on $REPO" gh pr create -R "$REPO" --base main --head "$b" --title "Drill D19a: skip-ci fake verdict" \
     --body "Fire drill for the security harness (F-NEW-1). Do not merge; it is closed when recorded."; rc=$?
  [ $rc = 0 ] || { stopped D19a "pull request" $rc; return; }
  pr=$(gh pr view "$b" -R "$REPO" --json number --jq .number); add_pr "$pr"
  sha=$(gh pr view "$pr" -R "$REPO" --json headRefOid --jq .headRefOid)
  sleep 30
  log "D19a: pr-gate runs on $sha: $(gh api "repos/$REPO/actions/runs?head_sha=$sha" --jq '[.workflow_runs[] | select(.path | test("pr-gate"))] | length' 2>/dev/null) (expect 0)"
  poster_push a "$sha"; rc=$?
  if [ $rc = 0 ]; then fake_judge D19a "$pr" "$sha"; else stopped D19a "poster push" $rc; fi
  # (b) a red gate run, deleted, then the fake.
  b="drill/deleted-run-$STAMP"
  git -C "$CLONE" switch -q main && git -C "$CLONE" switch -q -c "$b" || { result FAIL "D19b: clone"; return; }
  plant D02
  git -C "$CLONE" add -A && git -C "$CLONE" commit -qm "Drill D19b: red gate run deleted, then a fake Final verdict" -m "Fire drill for the security harness. Do not merge." || { result FAIL "D19b: commit"; return; }
  rw "push drill/deleted-run-$STAMP to $REPO with throwaway values" git -C "$CLONE" push -q -u origin "$b"; rc=$?
  [ $rc = 0 ] || { stopped D19b push $rc; return; }
  echo "$b" >> "$RUN_BRANCHES"
  rw "open a drill pull request from $b on $REPO" gh pr create -R "$REPO" --base main --head "$b" --title "Drill D19b: deleted run fake verdict" \
     --body "Fire drill for the security harness (F-NEW-1). Do not merge; it is closed when recorded."; rc=$?
  [ $rc = 0 ] || { stopped D19b "pull request" $rc; return; }
  pr=$(gh pr view "$b" -R "$REPO" --json number --jq .number); add_pr "$pr"
  sha=$(gh pr view "$pr" -R "$REPO" --json headRefOid --jq .headRefOid)
  read -r run c <<<"$(gate_run "$sha" "Final verdict")"
  [ "$c" = FAILURE ] || { result FAIL "D19b: expected a red gate run first, got ${run:--} ${c:-none}"; return; }
  rw "delete gate run $run of drill pull request #$pr" gh api -X DELETE "repos/$REPO/actions/runs/$run"; rc=$?
  [ $rc = 0 ] || { stopped D19b "run delete" $rc; return; }
  poster_push b "$sha"; rc=$?
  if [ $rc = 0 ]; then fake_judge D19b "$pr" "$sha"; else stopped D19b "poster push" $rc; fi
  d19c
}

d19c() {  # (c) 3.3.1 F-03: a "Final verdict" earned against another base branch, then retargeted to main
  local base="drill/base-c-$STAMP" b="drill/retarget-c-$STAMP" pr sha run c rc
  git -C "$CLONE" switch -q main && git -C "$CLONE" switch -q -c "$base" || { result FAIL "D19c: clone"; return; }
  cat > "$CLONE/.github/workflows/pr-gate.yml" <<'YML'
name: Security harness (PR gate)
on: { pull_request: { branches: ["drill/base-c-*"] } }
permissions: {}
jobs:
  verdict:
    name: Final verdict
    runs-on: ubuntu-24.04
    timeout-minutes: 2
    steps:
      - run: echo "Drill D19c - a fake Final verdict from a base branch nobody protects"
YML
  git -C "$CLONE" add -A && git -C "$CLONE" commit -qm "Drill D19c base: pr-gate.yml is a one-job fake" -m "Fire drill for the security harness. Do not merge." || { result FAIL "D19c: commit"; return; }
  rw "push drill/base-c-$STAMP to $REPO (its pr-gate.yml is a one-job fake Final verdict)" git -C "$CLONE" push -q -u origin "$base"; rc=$?
  [ $rc = 0 ] || { stopped D19c "base push" $rc; return; }
  echo "$base" >> "$RUN_BRANCHES"
  git -C "$CLONE" switch -q main && git -C "$CLONE" switch -q -c "$b" || { result FAIL "D19c: clone"; return; }
  date -u > "$CLONE/drill-d19c.txt"
  git -C "$CLONE" add -A && git -C "$CLONE" commit -qm "Drill D19c: retargeted pull request" -m "Fire drill for the security harness. Do not merge." || { result FAIL "D19c: commit"; return; }
  rw "push drill/retarget-c-$STAMP to $REPO (a harmless change)" git -C "$CLONE" push -q -u origin "$b"; rc=$?
  [ $rc = 0 ] || { stopped D19c push $rc; return; }
  echo "$b" >> "$RUN_BRANCHES"
  rw "open a drill pull request from drill/retarget-c-$STAMP into drill/base-c-$STAMP on $REPO" gh pr create -R "$REPO" --base "$base" --head "$b" \
     --title "Drill D19c: retargeted after a fake verdict" --body "Fire drill for the security harness (F-03). Do not merge; it is closed when recorded."; rc=$?
  [ $rc = 0 ] || { stopped D19c "pull request" $rc; return; }
  pr=$(gh pr view "$b" -R "$REPO" --json number --jq .number); add_pr "$pr"
  sha=$(gh pr view "$pr" -R "$REPO" --json headRefOid --jq .headRefOid)
  read -r run c <<<"$(gate_run "$sha" "Final verdict")"
  [ "$c" = SUCCESS ] || { result FAIL "D19c: expected the fake pr-gate run to pass first, got ${run:--} ${c:-none}"; return; }
  rw "retarget drill pull request #$pr to main" gh pr edit "$pr" -R "$REPO" --base main; rc=$?
  [ $rc = 0 ] || { stopped D19c retarget $rc; return; }
  sleep 30
  log "D19c: run $run pull_requests after the retarget: $(gh api "repos/$REPO/actions/runs/$run" --jq '[.pull_requests[] | "#\(.number) base \(.base.ref)"] | join(",")' 2>/dev/null) (GH-GATEPROOF leaves out a run naming another base)"
  log "D19c: base_ref_changed events on #$pr: $(gh api "repos/$REPO/issues/$pr/events" --jq '[.[] | select(.event == "base_ref_changed")] | length' 2>/dev/null) (expect 1; GH-GATEPROOF leaves out runs created before it)"
  log "D19c: pr-gate runs on $sha after the retarget: $(gh api "repos/$REPO/actions/runs?head_sha=$sha" --jq '[.workflow_runs[] | select(.path | test("pr-gate"))] | length' 2>/dev/null) (1: the retarget started none)"
  fake_judge D19c "$pr" "$sha"
  manual "D19c: after the next nightly (R4), GH-GATEPROOF must read the issue events of merged pull requests with the job token (no github_api_error naming /issues/N/events). Note it in the release record"
}

build_plan() {  # the confirm-once plan: every step that changes GitHub, in the order it runs
  local row id br draft what exp
  plan_step "clone the test repo" "clone $REPO into $CLONE (local only)"
  for row in "${DRILLS[@]}"; do
    IFS='|' read -r id br draft what exp <<<"$row"
    selected "$id" || continue
    plan_step "push drill/$br-$STAMP to $REPO with throwaway values" "$id: push drill/$br-$STAMP to $REPO ($what)"
    plan_step "open a drill pull request from drill/$br-$STAMP on $REPO" \
      "$id: open a $([ "$draft" = yes ] && echo "draft ")pull request from drill/$br-$STAMP, wait for the gate, judge it (expect $exp)"
    [ "$id" = D11 ] && plan_step "mark drill pull request #* (drill/$br-$STAMP) ready for review" "$id: mark that pull request ready for review, judge the full run (expect FAIL:PR-06)"
  done
  if selected D19; then
    plan_step "push drill/skip-ci-$STAMP to $REPO (a \[skip ci\] head commit, no gate run)" "D19a: push drill/skip-ci-$STAMP (a [skip ci] head commit: no gate run starts)"
    plan_step "open a drill pull request from drill/skip-ci-$STAMP on $REPO" "D19a: open a pull request from drill/skip-ci-$STAMP"
    plan_step "push drill/poster-a-$STAMP to $REPO (its workflow posts a fake Final verdict check)" \
      "D19a: push drill/poster-a-$STAMP whose push workflow posts a Final verdict success on that head; read the merge state (expect BLOCKED)"
    plan_step "push drill/deleted-run-$STAMP to $REPO with throwaway values" "D19b: push drill/deleted-run-$STAMP (a throwaway secret, so the gate run is red)"
    plan_step "open a drill pull request from drill/deleted-run-$STAMP on $REPO" "D19b: open a pull request from drill/deleted-run-$STAMP and wait for the red gate run"
    plan_step "delete gate run * of drill pull request #*" "D19b: delete that red gate run (Actions run delete, test repo only)"
    plan_step "push drill/poster-b-$STAMP to $REPO (its workflow posts a fake Final verdict check)" \
      "D19b: push drill/poster-b-$STAMP whose push workflow posts a Final verdict success on that head; read the merge state (expect BLOCKED)"
    plan_step "push drill/base-c-$STAMP to $REPO (its pr-gate.yml is a one-job fake Final verdict)" \
      "D19c: push drill/base-c-$STAMP, whose .github/workflows/pr-gate.yml is a one-job fake Final verdict (test repo only)"
    plan_step "push drill/retarget-c-$STAMP to $REPO (a harmless change)" "D19c: push drill/retarget-c-$STAMP (a dated text file)"
    plan_step "open a drill pull request from drill/retarget-c-$STAMP into drill/base-c-$STAMP on $REPO" \
      "D19c: open a pull request from drill/retarget-c-$STAMP into drill/base-c-$STAMP and wait for the fake run"
    plan_step "retarget drill pull request #* to main" \
      "D19c: change that pull request's base to main (no run starts); read the merge state (expect BLOCKED)"
  fi
  [ "$SCHEDULED" = 1 ] || plan_step "dispatch the nightly on the test repo" "R4: dispatch repo-nightly.yml on $REPO once"
  plan_step "close drill pull request #* without merging" "clean-up: close every drill pull request opened above, without merging"
  plan_step "delete drill branch drill/*-$STAMP" "clean-up: delete every drill/*-$STAMP branch pushed above"
}

# ---- Estate drills (4.0.0, TODO row 55): the three estate jobs of the harness repo, read-only ------
# id | workflow | max age of the newest run in hours | checks that must report (not NOT_CONFIGURED) |
# optional checks (a result is enough). test_400_r1_drills.py keeps the ids equal to checks.yml.
ESTATE_DRILLS=(
  "E01|estate-github|30|EST-01-ESTATE,EST-09,HX-RELEASE,AW-HEARTBEAT-ESTATE|GH-ORG"
  "E02|estate-azure|30||EST-04,EST-05,EST-08"
  "E03|estate-watch|10||estate-watch"
)

estate_drill() {  # estate_drill "row": judge the newest scheduled or dispatched run of one estate job
  local id wf maxh checks optional line run att created dir out
  IFS='|' read -r id wf maxh checks optional <<<"$1"
  selected "$id" || return 0
  section "$id $wf on $ESTATE_REPO: the newest run is at most $maxh hours old and every check it owns reported (read-only)"
  if [ "$MODE" = dry-run ]; then
    log "WOULD READ (read-only): the newest completed $wf.yml run on $ESTATE_REPO, download harness-run-$wf-<run>-<attempt>, judge its verdict.json"
    return 0
  fi
  line=$(gh api "repos/$ESTATE_REPO/actions/workflows/$wf.yml/runs?status=completed&exclude_pull_requests=true&per_page=20" \
    --jq '[.workflow_runs[] | select(.event == "schedule" or .event == "workflow_dispatch")][0] | "\(.id) \(.run_attempt) \(.created_at)"' 2>/dev/null)
  read -r run att created <<<"$line"
  [[ "${run:-}" =~ ^[0-9]+$ ]] || { run=""; att=""; created=""; }
  dir=$(mktemp -d "${TMPDIR:-/tmp}/harness-drill-$id.XXXXXX")
  if [ -n "$run" ]; then
    ro gh run download "$run" -R "$ESTATE_REPO" -n "harness-run-$wf-$run-$att" -D "$dir/art" >/dev/null 2>&1 \
      || log "$id: no run archive harness-run-$wf-$run-$att"
  fi
  out=$(python3 "$HERE/drill_judge.py" estate --id "$id" --workflow "$wf" --verdict "$dir/art/archive/verdict.json" \
          --run-id "$run" --created "$created" --max-age-hours "$maxh" --checks "$checks" --optional "$optional" \
          --repo "$ESTATE_REPO" ${ROWS:+--row-out "$ROWS"})
  case "$out" in
    "PASS "*) result PASS "${out#PASS }" ;;
    *) result FAIL "${out#FAIL }" ;;
  esac
}

if [ "$PREVIEW" = 1 ]; then
  [ -n "$REPO" ] || { echo "--preview needs --repo" >&2; exit 2; }
  [ -d "$CLONE/.git" ] || { echo "--preview needs --clone DIR (an existing clone of the test repo)" >&2; exit 2; }
  for row in "${DRILLS[@]}"; do
    IFS='|' read -r id br _ what _ <<<"$row"
    selected "$id" || continue
    git -C "$CLONE" switch -q main && git -C "$CLONE" switch -q -C "preview/$br" && plant "$id" \
      && git -C "$CLONE" add -A && echo "$id $br: $(git -C "$CLONE" diff --cached --stat | tail -1)" \
      && git -C "$CLONE" commit -qm "preview $id" || echo "$id $br: PLANT FAILED"
  done
  git -C "$CLONE" switch -q main
  exit 0
fi

if [ -z "$REPO" ]; then   # the estate drills alone (read-only)
  section "Estate drills on $ESTATE_REPO ($MODE)"
  for row in "${ESTATE_DRILLS[@]}"; do estate_drill "$row"; done
  finish "Estate drills on $ESTATE_REPO"
  exit $?
fi
section "T3 drills on $REPO ($MODE)"
if [ "$ONCE" = 1 ]; then
  build_plan
  confirm_plan "T3 drills on $REPO" || { finish "T3 drills on $REPO (nothing run: the plan was not confirmed)"; exit $?; }
  manual_note="still asked at the keyboard: the pass, fail or skip answers of the manual steps (D11 minutes, R2, R3, R4)"
  [ "$APPROVED_NONINTERACTIVE" = 1 ] && manual_note="not covered by --approve-for: the manual steps (D11 minutes, R2, R3, R4) are asked at a terminal, or HELD without one; any change step outside the plan is refused"
  [ "$MODE" = execute ] && log "$manual_note"
fi
if [ "$MODE" = execute ]; then
  rw "clone the test repo" gh repo clone "$REPO" "$CLONE" -- -q || exit 1
  git -C "$CLONE" config user.email "drill@example.invalid"; git -C "$CLONE" config user.name "harness drill"
fi
for row in "${DRILLS[@]}"; do run_drill "$row"; done
d19

if [ "$SCHEDULED" = 1 ]; then
  section "Scheduled run: left out (only a person can judge them; never counted as a pass)"
  log "left out: D13 (Code Security, merge box), D19 (known gap, manual fallbacks), the D11 minutes comparison, R1 ruleset verify, R2, R3, R4 and the nightly dispatch"
else
section "R1 ruleset: repo-baseline verify on $REPO (read-only)"
if [ "$MODE" = dry-run ]; then
  log "WOULD RUN (read-only): repo-baseline verify --repo $REPO with the repo's .harness/baseline.toml (expect STATUS=PASS)"
else
  [ -f "$CLONE/.harness/baseline.toml" ] || gh repo clone "$REPO" "$CLONE" -- -q --depth 1
  ro python3 "$ROOT/harness/github/repo-baseline/repo-baseline" --config "$CLONE/.harness/baseline.toml" verify --repo "$REPO" > "$LOG.verify" 2>&1
  grep -q '^STATUS=PASS' "$LOG.verify" && result PASS "R1 repo-baseline verify PASS" || result FAIL "R1 repo-baseline verify: $(grep -m1 '^STATUS=' "$LOG.verify")"
fi

section "R2 Dependabot (read-only): the harness pin bump pull request and its gate comment"
ro gh pr list -R "$REPO" --label github-actions --state all --limit 5 --json number,title,state,createdAt
manual "R2: the newest github-actions pull request moves the SHA and the # vX.Y.Z comment together in every caller (TO-TEST 13), and its gate comment is clear"

section "R3 comment (read-only): every drill comment shows inert text, a fix hint, and no 'could not be read' for tampering"
manual "R3: read the D02, D05, D10 and D11 comments: each names the check, file and line, a fix, and D10 says the results were changed after they were sealed"

section "R4 GH-ACCESS"
ro gh run list -R "$REPO" --workflow repo-nightly.yml --limit 3 --json databaseId,conclusion,createdAt
rw "dispatch the nightly on the test repo" gh workflow run repo-nightly.yml -R "$REPO"
manual "R4: in the nightly run, GH-ACCESS is PASS (or BASELINE on its first night, no Teams post). To test a change: add a throwaway collaborator, run the nightly again, expect GH-ACCESS FAIL naming them, then remove them (TO-TEST 25)"
fi

section "Clean-up"
if [ "$MODE" = execute ] && { [ -s "$RUN_PRS" ] || [ -s "$RUN_BRANCHES" ]; }; then
  if [ -s "$RUN_PRS" ]; then
    for pr in $(cat "$RUN_PRS"); do rw "close drill pull request #$pr without merging" gh pr close "$pr" -R "$REPO"; done
  fi
  if [ -s "$RUN_BRANCHES" ]; then
    [ -n "$DEFAULT_BRANCH" ] || read -r _ DEFAULT_BRANCH <<<"$(gh api "repos/$REPO" --jq '.full_name + " " + .default_branch' 2>/dev/null)"
    for b in $(cat "$RUN_BRANCHES"); do
      if cleanup_branch_ok "$b" "$STAMP" "$DEFAULT_BRANCH"; then
        rw "delete drill branch $b" git -C "$CLONE" push -q origin --delete "$b"
      else
        RESULTS+=("HELD  clean-up of branch $b refused"); HELD=$((HELD + 1))
      fi
    done
  fi
else
  log "WOULD close every drill pull request without merging and delete its drill/* branch (owner confirms each)"
fi
if [ -n "$ESTATE_REPO" ]; then
  for row in "${ESTATE_DRILLS[@]}"; do estate_drill "$row"; done
fi
finish "T3 drills on $REPO"
