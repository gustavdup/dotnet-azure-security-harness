# Local proof run

Run on 2026-12-14, on a Mac with Docker 29.2.1. No tools were installed on the host; every tool ran
from its official image. Nothing was pushed or published.

| Branch | Commit scanned |
| --- | --- |
| `main` | `80f1dcb` |
| `planted` | `2e2f9af` (merge of `main` into the twelve plant commits) |

Commits after these touch only this file.

## Tool versions

| Tool | Image |
| --- | --- |
| .NET SDK | `mcr.microsoft.com/dotnet/sdk:10.0` (SDK 10.0.405, runtime 10.0.16) |
| gitleaks | `zricethezav/gitleaks:v8.30.1` |
| semgrep CE | `semgrep/semgrep:1.188.0`, rule packs `p/csharp` and `p/secrets` |
| trivy | `aquasec/trivy:0.77.0`, scanners `vuln,secret` |
| checkov | `bridgecrew/checkov:3.4.15`, framework `bicep` |

## Commands

The whole run is scripted in `.harness-proof/run-proof.sh <branch> <output dir>`. It clones the
branch twice (a pristine copy for the scanners, so trivy reads only committed lock files, and a
build copy for the tests) and writes every report outside the scanned tree. The commands it runs,
with `$OUT` as the output folder:

```sh
# xUnit: build and all tests
# CI=true turns on RestoreLockedMode (Directory.Build.props), as GitHub Actions does
docker run --rm -e CI=true -v "$OUT/build":/src -v harness-nuget:/root/.nuget/packages -w /src mcr.microsoft.com/dotnet/sdk:10.0 \
  sh -c "dotnet build HarnessSample.sln -v q && dotnet test HarnessSample.sln --no-build --logger 'trx;LogFilePrefix=tests'"

# gitleaks, branch history, default rules plus the custom rules
docker run --rm -v "$OUT/scan":/repo -v "$OUT":/out zricethezav/gitleaks:v8.30.1 git /repo \
  --config /repo/.harness-proof/gitleaks.toml --log-opts="<branch>" \
  --report-format json --report-path /out/gitleaks-git.json --redact --exit-code 0

# gitleaks, working tree, default rules plus the custom rules
docker run --rm -v "$OUT/scan":/repo -v "$OUT":/out zricethezav/gitleaks:v8.30.1 dir /repo \
  --config /repo/.harness-proof/gitleaks.toml --report-format json --report-path /out/gitleaks-dir.json --redact --exit-code 0

# gitleaks, working tree, default rules only
docker run --rm -v "$OUT/scan":/repo -v "$OUT":/out zricethezav/gitleaks:v8.30.1 dir /repo \
  --report-format json --report-path /out/gitleaks-default.json --redact --exit-code 0

# semgrep CE
docker run --rm -v "$OUT/scan":/src -v "$OUT":/out -w /src semgrep/semgrep:1.188.0 \
  semgrep scan --config p/csharp --config p/secrets --metrics=off --quiet --json --output /out/semgrep.json

# trivy fs
docker run --rm -v "$OUT/scan":/src -v "$OUT":/out -v harness-trivy-cache:/root/.cache aquasec/trivy:0.77.0 \
  fs --scanners vuln,secret --ignorefile /src/.trivyignore --skip-dirs /src/.git --format json --output /out/trivy.json /src

# checkov on infra/
docker run --rm -v "$OUT/scan/infra":/tf bridgecrew/checkov:3.4.15 -d /tf --framework bicep --compact --quiet -o json
```

Supplementary, for P11 only (none of the four scanners looks at the SDK pin):

```sh
python3 -I .harness-proof/check_sdk_currency.py global.json
```

Attribution run for the tests (each plant cherry-picked alone onto `main`, then the gate tests):

```sh
.harness-proof/run-isolation.sh <output dir>
```

## Results on `main`

Everything passes.

| Check | Result |
| --- | --- |
| Build | succeeds with `CI=true` (locked-mode restore against the committed lock files); NuGet Audit prints NU1903 warnings for AutoMapper 14.0.0 (accepted, see `.trivyignore`) |
| Tests | 18 of 18 pass: `HarnessSample.Tests` 4, `HarnessSample.Web.Tests` 1, `HarnessSample.SecurityTests` 7, `HarnessSample.ProductionExposureTests` 6 |
| gitleaks (git, custom) | 0 findings |
| gitleaks (dir, custom) | 0 findings |
| gitleaks (dir, default) | 0 findings |
| semgrep | 0 findings, 0 errors (one template false positive on `AccountController` is suppressed inline with a reason) |
| trivy | 0 vulnerabilities, 0 secrets (4 accepted CVEs in `.trivyignore`, each with a reason and expiry) |
| checkov | 25 passed, 0 failed, 1 skipped (`CKV_AZURE_43`: computed storage account name, reason inline) |
| SDK currency probe | PASS: 10.0.405 is the latest SDK on the active 10.0 channel |

## Results on `planted`

| Check | Result |
| --- | --- |
| Build | succeeds (P11's `rollForward: latestMajor` resolves to SDK 10.0.405); NU1903 for `System.Data.SqlClient` 4.8.5 appears in every project that resolves it |
| Tests | 12 failures: T01, T02 (GetAll), T03a, T03b, T03c, all 6 T04 tests, and the template test `HomeController_Tests.Index_Test`. `HarnessSample.Tests` still passes |
| gitleaks (git, custom) | 3: `harness-jwt-security-key` (Web.Host appsettings.json:16), `harness-cipher-pass-phrase-literal` (HarnessSampleConsts.cs:26), `harness-json-password-value` (Web.Host appsettings.json:24) |
| gitleaks (dir, custom) | 5: the three above, plus `harness-certificate-file` and the default `pkcs12-file` on `harness-signing.pfx` |
| gitleaks (dir, default) | 1: `pkcs12-file` on `harness-signing.pfx` |
| semgrep | 1: `csharp-sqli` at UserReportRepository.cs:29 (ERROR) |
| trivy | `System.Data.SqlClient` 4.8.5, CVE-2024-0056, HIGH, in 9 lock files; 0 secrets |
| checkov | 24 passed, 1 failed: `CKV_AZURE_44` (storage minimum TLS) |
| SDK currency probe | FAIL: 8.0.100, channel 8.0 out of support since 2026-11-10, older feature band than 8.0.428 |

## Test attribution (each plant alone on `main`)

| Plant | Tests that fail | Notes |
| --- | --- | --- |
| P01 | T03a | The Production host still boots: the template's startup guard only rejects the template's own key |
| P02 | T03b; all 6 T04 tests | T04 fails because the template's Production guard refuses to start with the public pass phrase. That is a second, real catch, but not P12 |
| P03 | none | not a test target |
| P04 | none | not a test target |
| P05 | none | not a test target |
| P06 | T01 | |
| P07 | T02 `GetAll` | `GetAsync` by id still throws, because only `GetAllAsync` was changed |
| P08 | none | SAST only |
| P09 | none | not a test target |
| P10 | T03c; template `HomeController_Tests.Index_Test` | the template test signs in with the configured seed password |
| P11 | none | not a test target |
| P12 | T04 Swagger (3 paths) | T04 Hangfire tests still pass: Hangfire is not wired up on either branch |

On `main` alone, all security tests pass, so each failure above is caused by its plant.
The isolation run used the first versions of the P11 and P12 commits (`8196eb5`, `ceedcc9`). P11
was later re-committed without a comment in `global.json`, which also re-created P12 (`7ca78b2`)
with an identical diff; neither change affects which tests fail.

## Catch matrix

Y = caught, `-` = missed, blank = not this tool's job. "Custom" means caught only by a rule in
`.harness-proof/gitleaks.toml`, not by the default rules.

| Plant | Expected gate | xUnit | gitleaks (git) | gitleaks (dir) | semgrep | trivy | checkov | Overall |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| P01 JWT key | secret scan, T03a | Y (T03a) | Y custom | Y custom | - | - | | caught; default secret rules miss it |
| P02 pass phrase | T03b | Y (T03b, also T04) | Y custom | Y custom | - | - | | caught |
| P03 `.pfx` and password | secret scan | | password: Y custom; `.pfx`: - | `.pfx`: Y default and custom; password: Y custom | - | - | | caught; history scan misses the binary `.pfx` |
| P04 connection string | secret scan | | - | - | - | - | | **missed by every tool** |
| P05 vulnerable package | dependency | | | | | Y (CVE-2024-0056) | | caught (also NuGet Audit NU1903) |
| P06 missing authorisation | T01 | Y (T01) | | | - | | | caught by test only |
| P07 cross-tenant read | T02 | Y (T02) | | | - | | | caught by test only |
| P08 SQL concatenation | SAST | | | | Y (`csharp-sqli`) | | | caught |
| P09 Bicep storage | IaC | | | | | | TLS 1.0: Y (`CKV_AZURE_44`); public blob: - | **partly missed** |
| P10 seed password | T03c | Y (T03c) | | | - | | | caught by test only |
| P11 SDK pin | runtime currency | | | | | | | missed by the four tools; caught by the supplementary probe |
| P12 Swagger in Production | T04 | Y (T04) | | | - | | | caught by test only |

## Findings for the harness

1. **P04 is missed by everything.** A SQL connection string with `User ID=...;Password=...` in an
   `appsettings.json` passes gitleaks default rules, semgrep `p/secrets` and trivy's secret
   scanner. The harness needs a custom rule (for example a gitleaks rule on
   `(?i)password\s*=\s*[^;"]{6,}` inside connection strings) or a config test.
2. **Default secret rules miss ABP-shaped secrets.** P01 (JWT key in JSON), P02 (pass phrase
   constant) and the P03 password are caught only by the custom gitleaks rules. trivy's secret
   scanner and semgrep `p/secrets` found none of P01 to P04.
3. **gitleaks history mode does not see the `.pfx`.** In `git` mode neither the default
   `pkcs12-file` rule nor the custom path rule fired on the committed binary; in `dir` mode both
   did. Run gitleaks in both modes, or add a separate check for key containers
   (`*.pfx`, `*.p12`, `*.pem` with private keys).
4. **checkov has no Bicep/ARM check for `allowBlobPublicAccess`.** `CKV_AZURE_190` exists for
   Terraform only; for Bicep only the TLS half of P09 is caught. The harness needs a custom
   checkov policy or another IaC tool (for example PSRule for Azure) for public blob access.
5. **semgrep `p/csharp` knows nothing about ABP.** It does not see P06 (its authorisation rule only
   matches MVC `Controller` classes), P07, P10 or P12. Those are caught only by the xUnit gates,
   so the harness must run them.
6. **semgrep's SQL injection rule only covers `SqlCommand`/`CommandText`-style sinks.** P08 was
   written with `DbCommand.CommandText`, which it catches. The same bug written with EF Core
   `FromSqlRaw` or `ExecuteSqlRaw` would not be caught by `p/csharp`.
7. **No scanner checks the SDK pin (P11).** The harness needs its own currency check against the
   .NET release index; `check_sdk_currency.py` shows the logic.
8. **trivy needs lock files.** It does not read `PackageReference` in `.csproj` files, so P05 is
   only visible because `RestorePackagesWithLockFile` is on and the lock files are committed.
   NuGet Audit (NU1903 during restore) catches it independently.
9. **Accepted risk on `main`.** AutoMapper 14.0.0 (three high advisories, pinned by ABP 10.5.2)
   and summernote (no fix) are suppressed in `.trivyignore` with expiry dates. NuGet Audit still
   warns about AutoMapper on every build, so a harness that fails on NU1903 must carry the same
   suppression.
