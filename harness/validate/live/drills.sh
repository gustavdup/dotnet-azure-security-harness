#!/usr/bin/env bash
# T3 live GitHub drills (harness/docs/TESTING.md): planted pull requests on a TEST product repo
# that runs the harness release under test, plus the ruleset, Dependabot, comment and GH-ACCESS
# checks. Never point it at a real product repo: the drills push throwaway secrets and keys.
#
# usage: harness/validate/live/drills.sh --repo OWNER/TEST-APP [--only D02,D05] [--clone DIR]
#                                        [--dry-run | --read-only | --execute]
#   --dry-run (default) prints every step. --read-only runs the read-only checks (R1 to R4) only.
#   --preview plants every drill on a local branch of --clone (an existing clone) and prints what
#   changed; nothing is pushed. --execute opens the drill pull requests; the owner confirms each push, pull request, ready
#   switch and close on the terminal. Drill secrets and keys are generated throwaway values.
# Needs: gh (signed in as the repo admin), git, python3; dotnet or Docker for the package drill.
# Run time: about 5 minutes per drill (the gate run); about 1 hour for all 18, mostly waiting.
# Afterwards: close every drill pull request without merging and delete the drill/* branches
# (the script offers both). A drill commit stays reachable through refs/pull/N/head on GitHub.
set -uo pipefail
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(cd "$HERE/../../.." && pwd)
. "$HERE/common.sh"
parse_mode "$@"; set -- "${ARGS[@]+"${ARGS[@]}"}"
REPO=""; ONLY=""; CLONE=""; PREVIEW=0
while [ $# -gt 0 ]; do
  case "$1" in
    --repo) REPO=$2; shift ;;
    --only) ONLY=$2; shift ;;
    --clone) CLONE=$2; shift ;;
    --preview) PREVIEW=1 ;;
    -h|--help) sed -n '2,16p' "$0"; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
  shift
done
[ -n "$REPO" ] || { echo "--repo OWNER/TEST-APP is required" >&2; exit 2; }
need gh git python3
STAMP=$(date -u +%Y%m%d%H%M)
CLONE=${CLONE:-$(mktemp -d "${TMPDIR:-/tmp}/harness-drills.XXXXXX")/app}

# Drill table: id | branch | draft (yes/no) | what it plants | expected outcome
# expected: FAIL:<check ids the comment must name> | ERROR:<ids that could not run> | PASS | DRAFT-FAIL:<ids> | MERGE-BLOCKED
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

wait_verdict() {  # wait_verdict PR NAME: print the conclusion of the named check (or TIMEOUT)
  local pr=$1 name=$2 i c
  for i in $(seq 1 60); do
    c=$(gh pr view "$pr" -R "$REPO" --json statusCheckRollup --jq \
        "[.statusCheckRollup[] | select(.name == \"$name\" and .status == \"COMPLETED\") | .conclusion] | last // empty" 2>/dev/null)
    [ -n "$c" ] && { echo "$c"; return 0; }
    sleep 20
  done
  echo TIMEOUT
}

comment_body() {
  gh api "repos/$REPO/issues/$1/comments" --paginate --jq '.[] | select(.body | contains("<!-- harness-verdict -->")) | .body' | tail -c 60000
}

judge() {  # judge ID PR EXPECTED
  local id=$1 pr=$2 exp=$3 c body ids missing="" st
  case "$exp" in
    PASS) c=$(wait_verdict "$pr" "Final verdict"); [ "$c" = SUCCESS ] && result PASS "$id control: Final verdict $c" || result FAIL "$id control: Final verdict $c" ;;
    FAIL:*|DRAFT-FAIL:*|ERROR:*)
      name="Final verdict"; [ "${exp%%:*}" = DRAFT-FAIL ] && name="Draft verdict"
      c=$(wait_verdict "$pr" "$name"); body=$(comment_body "$pr"); ids=${exp#*:}
      for x in ${ids//,/ }; do grep -q "$x" <<<"$body" || missing+=" $x"; done
      if [ "$c" = FAILURE ] && [ -z "$missing" ]; then result PASS "$id: $name $c, comment names $ids"
      else result FAIL "$id: $name $c; comment missing:${missing:- none}"; fi
      if [ "$id" = D12 ]; then
        st=$(gh pr view "$pr" -R "$REPO" --json mergeStateStatus --jq .mergeStateStatus)
        log "D12 merge state $st (a fake 'Final verdict' success may still count for the ruleset: known gap, TODO.md section 2 item 4)"
      fi ;;
    MERGE-BLOCKED)
      c=$(wait_verdict "$pr" "Final verdict"); sleep 60
      st=$(gh pr view "$pr" -R "$REPO" --json mergeStateStatus --jq .mergeStateStatus)
      [ "$st" = BLOCKED ] && result PASS "$id: Final verdict $c, merge state $st (code scanning rule)" \
                          || result FAIL "$id: Final verdict $c, merge state $st (expected BLOCKED by the code scanning rule)" ;;
  esac
}

run_drill() {  # run_drill "row"
  IFS='|' read -r id br draft what exp <<<"$1"
  [ -n "$ONLY" ] && [[ ",$ONLY," != *",$id,"* ]] && return 0
  section "$id $br: $what (expect $exp)"
  local b="drill/$br-$STAMP" pr
  if [ "$MODE" != execute ]; then
    log "WOULD plant $id in a clone of $REPO, push $b, open a $([ "$draft" = yes ] && echo "draft ")pull request, wait for the verdict, read the comment"
    return 0
  fi
  git -C "$CLONE" switch -q main && git -C "$CLONE" pull -q --ff-only && git -C "$CLONE" switch -q -c "$b" || { result FAIL "$id: clone"; return; }
  plant "$id"
  git -C "$CLONE" add -A && git -C "$CLONE" commit -qm "Drill $id: $what" -m "Fire drill for the security harness. Do not merge." || { result FAIL "$id: nothing planted"; return; }
  rw "push a drill branch with throwaway values" git -C "$CLONE" push -q -u origin "$b" || { result HELD "$id"; return; }
  rw "open a drill pull request" gh pr create -R "$REPO" --base main --head "$b" $([ "$draft" = yes ] && echo --draft) \
     --title "Drill $id: $br" --body "Fire drill for the security harness ($what). Expected: $exp. Do not merge; it is closed when recorded." || { result HELD "$id"; return; }
  pr=$(gh pr view "$b" -R "$REPO" --json number --jq .number)
  judge "$id" "$pr" "$exp"
  if [ "$id" = D11 ]; then
    rw "mark the drill pull request ready for review" gh pr ready "$pr" -R "$REPO" && judge "D11-ready" "$pr" "FAIL:PR-06"
    manual "D11: compare the billed minutes of the draft run with the ready run (Actions usage), and note both in the release record"
  fi
  echo "$pr $b" >> "$LOG.prs"
}

if [ "$PREVIEW" = 1 ]; then
  [ -d "$CLONE/.git" ] || { echo "--preview needs --clone DIR (an existing clone of the test repo)" >&2; exit 2; }
  for row in "${DRILLS[@]}"; do
    IFS='|' read -r id br _ what _ <<<"$row"
    [ -n "$ONLY" ] && [[ ",$ONLY," != *",$id,"* ]] && continue
    git -C "$CLONE" switch -q main && git -C "$CLONE" switch -q -C "preview/$br" && plant "$id" \
      && git -C "$CLONE" add -A && echo "$id $br: $(git -C "$CLONE" diff --cached --stat | tail -1)" \
      && git -C "$CLONE" commit -qm "preview $id" || echo "$id $br: PLANT FAILED"
  done
  git -C "$CLONE" switch -q main
  exit 0
fi
section "T3 drills on $REPO ($MODE)"
if [ "$MODE" = execute ]; then
  rw "clone the test repo" gh repo clone "$REPO" "$CLONE" -- -q || exit 1
  git -C "$CLONE" config user.email "drill@example.invalid"; git -C "$CLONE" config user.name "harness drill"
fi
for row in "${DRILLS[@]}"; do run_drill "$row"; done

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
ro gh run list -R "$REPO" --workflow nightly-estate.yml --limit 3 --json databaseId,conclusion,createdAt
rw "dispatch the nightly on the test repo" gh workflow run nightly-estate.yml -R "$REPO"
manual "R4: in the nightly run, GH-ACCESS is PASS (or BASELINE on its first night, no Teams post). To test a change: add a throwaway collaborator, run the nightly again, expect GH-ACCESS FAIL naming them, then remove them (TO-TEST 25)"

section "Clean-up"
if [ "$MODE" = execute ] && [ -s "$LOG.prs" ]; then
  while read -r pr b; do
    rw "close drill pull request #$pr without merging" gh pr close "$pr" -R "$REPO"
    rw "delete drill branch $b" git -C "$CLONE" push -q origin --delete "$b"
  done < "$LOG.prs"
else
  log "WOULD close every drill pull request without merging and delete its drill/* branch (owner confirms each)"
fi
finish "T3 drills on $REPO"
