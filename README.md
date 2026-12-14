# HarnessSample: test target for the GitHub Actions security harness

This repo holds two things:

| Paths | What | Copy into your repo? |
| --- | --- | --- |
| `.github/`, `harness/` | The security harness. Operator guide: [harness/README.md](harness/README.md); setup: [harness/docs/SETUP-GUIDE.md](harness/docs/SETUP-GUIDE.md) | Yes |
| `src/`, `test/`, `infra/`, `build/`, `docker/`, `HarnessSample.sln`, `Directory.Build.props`, `global.json`, `NuGet.Config`, `LICENSE.template-MIT`, `PLANTS.md`, `PROOF-RUN.md`, `.harness-proof/`, `.dockerignore`, `.trivyignore` | The sample application used to test the harness. Do not copy into your repo. Its tests, including the example security tests T01 to T04, were written for this sample app: write your own for your app | No |

The harness finds the application through `harness/config/app.yml` (here the repo root).
The rest of this page describes the sample application.

> **Warning.** This repository is a test target. Every secret, password, key and certificate on the
> `planted` branch is fake, generated for this repository and worthless. Never put real data,
> real credentials or real connection strings in this repository, and never deploy it.

## What this is

HarnessSample is a stand-in for a small ASP.NET Zero line-of-business application. It is built from
the free, MIT-licensed ASP.NET Boilerplate startup template
([aspnetboilerplate/module-zero-core-template](https://github.com/aspnetboilerplate/module-zero-core-template),
`master` at commit `e1fc7b61a9658c0a1aef0d9f7c6c3b0a2df3e9db`, December 2026; template licence in
`LICENSE.template-MIT`). It has the same shape as the real application the harness protects:

| Part | Here |
| --- | --- |
| Framework | ASP.NET Boilerplate (`Abp.*` 10.5.2), module-zero (users, roles, tenants) |
| Runtime | .NET 10 (`net10.0`), C# |
| Front end | `HarnessSample.Web.Mvc` (MVC UI only; the Angular, React and Vue front ends were dropped) |
| API | `HarnessSample.Web.Host` (ABP dynamic Web API, Swagger outside Production) |
| Data | EF Core with `UseSqlServer` (Azure SQL in the real app); EF Core in-memory in tests |
| Infra | `infra/main.bicep`: one Function App and its storage account |
| Containers | none in use; `Dockerfile`s and `docker/mvc` are template leftovers |

The template was renamed from `AbpCompanyName.AbpProjectName` to `HarnessSample` and retargeted from
`net9.0` to `net10.0`. ABP 10.5.2 ships `net9.0` assemblies only; they load and pass the tests on the
.NET 10 runtime, so EF Core and the ASP.NET Core packages stay on the 9.0.x line ABP is built
against (9.0.23).

## Branches

| Branch | Meaning |
| --- | --- |
| `main` | Clean. Passes every gate: build, all tests, gitleaks, semgrep, trivy and checkov. |
| `planted` | `main` plus one commit per planted defect (P01 to P12). Every gate that targets a plant must fail. |

Each plant is its own commit, so you can revert it or cherry-pick it onto `main` on its own.
Plants are labelled in code with `HARNESS-PLANT Pxx` comments, except where the comment itself would
be the finding or the format has no comments. `PLANTS.md` lists each plant: the file and line, the
gate class that should catch it, the expected result on each branch, and the commit SHA.
`PROOF-RUN.md` records what each scanner actually caught when run locally.

## What `main` changes from the template

The template ships defaults that are real risks. On `main` they are replaced:

* **JWT signing key.** `Authentication:JwtBearer:SecurityKey` is empty in every `appsettings*.json`.
  The key comes from Key Vault through the `Authentication__JwtBearer__SecurityKey` App Service
  setting. Production refuses to start without it; other environments use a random per-process key.
* **SimpleStringCipher pass phrase.** `HarnessSampleConsts.DefaultPassPhrase` reads the
  `HARNESSSAMPLE_PASSPHRASE` environment variable (a Key Vault reference). Production refuses to start
  without it, or with a template value.
* **Admin password.** No shared default password. The seeders and tenant creation use
  `App__AdminSeedPassword` (Key Vault); if it is not set, a random password nobody knows is used and
  the admin must set one through password reset. `User.DefaultPassword` (`123qwe`) is gone.
  Limitation: ABP module-zero has no "must change password at next login" flag, so nothing forces
  the admin to change a supplied seed password after first sign-in.
* **Swagger** is registered only outside Production. Hangfire is not wired up at all.
* **Connection strings with passwords** (`appsettings.Staging.json`, `docker/mvc/docker-compose.yml`)
  were removed. The committed connection string uses integrated security for local development only.
* The anonymous `TestNotification` demo action on the Web.Host `HomeController` was removed.
* Dependencies: lock files are committed (`RestorePackagesWithLockFile`), the MyGet nightly feed was
  removed from `NuGet.Config`, `Microsoft.Bcl.Cryptography` is lifted to 10.0.16, and the MVC
  `yarn.lock` resolves `moment`, `sweetalert2` and `ws` to fixed versions.
* Accepted findings: `.trivyignore` lists the AutoMapper 14.0.0 advisories (pinned by ABP, no
  compatible fix) and summernote (no fix published), each with a reason and an expiry date.
  NuGet Audit is left at the SDK defaults, so `dotnet build` still prints the AutoMapper
  warnings; the harness decides whether they fail the build.

## Build and test with Docker

No .NET SDK is needed on the host. From the repository root:

```sh
docker run --rm -v "$PWD":/src -v harness-nuget:/root/.nuget/packages -w /src \
  mcr.microsoft.com/dotnet/sdk:10.0 sh -c "dotnet build HarnessSample.sln && dotnet test HarnessSample.sln --no-build"
```

`global.json` pins SDK `10.0.405` with `rollForward: latestFeature`. The named volume
`harness-nuget` caches NuGet packages between runs. Tests use EF Core in-memory; no SQL Server is
needed. Test secrets are generated per run in `test/HarnessSample.Tests/TestSecrets.cs` and passed
through the same environment variables App Service uses.

## Test projects

| Project | What it holds |
| --- | --- |
| `test/HarnessSample.Tests` | Template tests, plus the shared ABP test base and `TestSecrets` |
| `test/HarnessSample.Web.Tests` | Template MVC integration test |
| `test/HarnessSample.SecurityTests` | Harness gates T01 to T03 |
| `test/HarnessSample.ProductionExposureTests` | Harness gate T04 (own process: it boots the real Web.Host in Production) |

| Gate | Test | Catches |
| --- | --- | --- |
| T01 | Every app service method (ABP dynamic API) and API controller action needs authorisation, unless listed in `test/HarnessSample.SecurityTests/Security/anonymous-allowlist.txt` (method level, with a reason; stale entries fail) | P06 |
| T02 | Two seeded tenants; tenant A's admin cannot read tenant B's users through `UserAppService` (`GetAllAsync` and `GetAsync`) | P07 |
| T03a/b/c | No committed `appsettings*.json` has a non-empty JWT `SecurityKey`; the pass phrase is not a template default and comes from the environment; seeded admins do not use `123qwe` | P01, P02, P10 |
| T04 | The real Web.Host `Startup` in the Production environment returns 404 for Swagger and Hangfire paths (after a sanity check that the host is up) | P12 |

Run only the gates:

```sh
docker run --rm -v "$PWD":/src -v harness-nuget:/root/.nuget/packages -w /src mcr.microsoft.com/dotnet/sdk:10.0 \
  sh -c "dotnet test test/HarnessSample.SecurityTests && dotnet test test/HarnessSample.ProductionExposureTests"
```

## Scanners

The local proof run uses the scanners' official Docker images; see `PROOF-RUN.md` for the exact
commands and results. `.harness-proof/gitleaks.toml` extends the default gitleaks rules with four
structural rules for P01 to P03.

## Rules for this repository

* Fake values only. Nothing in this repository is a valid credential anywhere.
* Do not push real data, real hostnames or real company names.
* Do not deploy this code.
