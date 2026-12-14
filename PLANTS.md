# Planted defects

Every value below is fake, generated for this repository, and not a valid credential anywhere.

The `planted` branch is `main` plus one commit per plant, in order P01 to P12. Each commit touches
only its own plant, so it can be reverted from `planted` or cherry-picked onto `main` on its own.
File and line refer to the file on the `planted` branch. In code, each plant carries a
`HARNESS-PLANT Pxx` comment, with two exceptions: the `.pfx` file in P03 is binary, so its label
is the config comment next to its password; and `global.json` (P11) has no comment, because
strict JSON readers such as `jq` and `setup-dotnet` reject comments there, so its label is this
table and the commit message.

Expected result: **FAIL** on `planted` means the named gate must report the plant. **PASS** on
`main` means the same gate is clean there. `PROOF-RUN.md` records what each tool actually did.

| Id | File and line (on `planted`) | Defect | Gate class | `planted` | `main` | Commit |
| --- | --- | --- | --- | --- | --- | --- |
| P01 | `src/HarnessSample.Web.Host/appsettings.json:16` | Hard-coded `Authentication:JwtBearer:SecurityKey` | secret scan; ABP guard (T03a) | FAIL | PASS | `122b0c8e2fa1925dc4a331af2a4ffedc033fd571` |
| P02 | `src/HarnessSample.Core/HarnessSampleConsts.cs:26` | `DefaultPassPhrase` set to the template default `gsKxGZ012HLL3MI5` | ABP guard (T03b); secret scan (custom rule) | FAIL | PASS | `fef8aa3f0d176c0794858d8e5083df41a526ef44` |
| P03 | `src/HarnessSample.Web.Host/Certificates/harness-signing.pfx` and `src/HarnessSample.Web.Host/appsettings.json:24` | Committed self-signed `.pfx` (CN=harness-sample-fake.invalid) and its password in config | secret scan | FAIL | PASS | `f11c6f3a78087925ccc7d9e29bf59fcbb70e302e` |
| P04 | `src/HarnessSample.Migrator/appsettings.json:4` | SQL connection string with `User ID` and `Password` | secret scan | FAIL | PASS | `5893214e5653e02c9d595923f13485d9bff56993` |
| P05 | `src/HarnessSample.EntityFrameworkCore/HarnessSample.EntityFrameworkCore.csproj:18` (and the regenerated `packages.lock.json` files) | `System.Data.SqlClient` 4.8.5: GHSA-98g6-xh36-x2p7, CVE-2024-0056, high, fixed in 4.8.6 | dependency | FAIL | PASS | `3dd6defd9f70eff32c75116686dff18fb48d6f22` |
| P06 | `src/HarnessSample.Application/Users/UserLookupAppService.cs:15` | New app service with no `[AbpAuthorize]`; `GetUserEmailsAsync` returns every user's name and e-mail to anonymous callers | authz test (T01) | FAIL | PASS | `8f0a14290b41eb20cc6e9e79da00da6ac69514df` |
| P07 | `src/HarnessSample.Application/Users/UserAppService.cs:97-105` | `GetAllAsync` runs inside `DisableFilter(AbpDataFilters.MayHaveTenant)`: cross-tenant read | tenant test (T02) | FAIL | PASS | `0c54ef88f1d3743a8823ecf73a16f7b9a4a28a53` |
| P08 | `src/HarnessSample.EntityFrameworkCore/EntityFrameworkCore/Repositories/UserReportRepository.cs:29` | Request input (`surname`) concatenated into `DbCommand.CommandText`, reached from `UserReportAppService.CountBySurnameAsync` | SAST | FAIL | PASS | `8ad6b3a1e08973f2f95d59e810dcfd277a13c96d` |
| P09 | `infra/main.bicep:29-30` | Storage account `minimumTlsVersion: 'TLS1_0'` and `allowBlobPublicAccess: true` | IaC | FAIL | PASS | `02edf84e073d7be0b2b69a0f27ae585c1555047e` |
| P10 | `src/HarnessSample.EntityFrameworkCore/EntityFrameworkCore/Seed/Host/HostRoleAndUserCreator.cs:85` | Host admin seeded with the template password `123qwe` | ABP guard (T03c) | FAIL | PASS | `628052b5476bfd50c795266e5522945bc26d4365` |
| P11 | `global.json:3` | SDK pinned to `8.0.100`: .NET 8 is out of support (end of life 2026-11-10) and 8.0.100 is its first, unpatched SDK. `rollForward: latestMajor` keeps the build working | runtime currency | FAIL | PASS | `4cee0ee074e85e2bcf55543a90517a487ee9e5f4` |
| P12 | `src/HarnessSample.Web.Host/Startup/Startup.cs:84` | `IsSwaggerEnabled` returns `true`: Swagger document and UI served in Production | exposure (T04) | FAIL | PASS | `7ca78b203e2f6182cf351ad4ab4b8112f3d8ec95` |

## Notes for the harness

* **Side effects on `planted`.** Some plants trip more than their own gate when they are all
  present together:
  * P02 also makes the Production host refuse to start: the template's own startup guard rejects
    the public pass phrase. So on the full `planted` branch, T04 fails for P02 as well as for P12.
  * P10 also breaks the template test `HomeController_Tests.Index_Test`, which signs in as the
    host admin with the configured seed password.
  * `PROOF-RUN.md` has an isolation run (each plant cherry-picked alone onto `main`) that shows
    which test fails for which plant.
* **P01 and P03 both edit `src/HarnessSample.Web.Host/appsettings.json`**, in different sections,
  so each cherry-picks cleanly onto `main` on its own.
* **P05 changes lock files.** The plant regenerates every `packages.lock.json` that resolves
  `System.Data.SqlClient`, because trivy reads lock files, not `.csproj` files.
* **P08 is SAST only.** The service method is authorised, so T01 stays green, and EF Core
  in-memory cannot run raw SQL, so no test exercises it.
* **P11 is not visible to any of the four scanners.** The harness needs its own currency check;
  `.harness-proof/check_sdk_currency.py` is the stand-in used for the proof run.
