# Example integration tests for the critical paths

These tests were written for the sample ASP.NET Boilerplate app (MVC plus Web.Host API, .NET 10)
that the harness is tested on. Like [`examples/security-tests/`](../security-tests/README.md) they
are **models**: read them, then write your own against your app. They use the sample app's
namespaces and its test base project (`HarnessSample.Tests`, for `TestSecrets`), which are not in
this folder.

Each test class carries a `[Trait("Harness", "critical:<name>")]`. The coverage check (HX-COVERAGE)
reads `critical_paths` in `.harness/app.yml`: when it finds code for a critical path and no test
with that trait, it reports a `missing-test` gap that names the example to copy from here.

| File | Trait | What it proves |
| --- | --- | --- |
| `IntegrationTestHost.cs` | (none) | The shared host: the app's real Web.Host `Startup` on an in-process TestServer, the database swapped for EF Core in-memory, a second tenant, helpers to sign in and to create a user with no roles |
| `SignInTests.cs` | `critical:sign-in` | Sign-in through `/api/TokenAuth/Authenticate` gives a token that identifies the user in the right tenant; a wrong password gets no token; a protected API refuses no token and a forged token |
| `TenantResolutionTests.cs` | `critical:tenant-resolution` | Without a login the tenant header picks the tenant (no header is the host); a signed-in user's tenant comes from the token, and the header cannot move them to another tenant |
| `DataAccessTests.cs` | `critical:data-access` | A typical EF Core query through the app's repository (filter, order, project, page) returns only the current tenant's rows, and the rows it leaves out do exist |
| `KeyApiTests.cs` | `critical:key-api` | A key API (the user list) answers a user with its permission and refuses a signed-in user without it (403, with a control call that proves the token is good) |

## Using them in your app

1. Make a test project next to your other test projects, for example
   `test/YourApp.IntegrationTests/YourApp.IntegrationTests.csproj`, and add it to the solution named
   in `.harness/app.yml`. Do not name it `*.SecurityTests`: these run as PR-06 (unit and integration
   tests in the build job), not as PR-06-SEC. The project the sample app uses:

   ```xml
   <Project Sdk="Microsoft.NET.Sdk">
     <PropertyGroup>
       <TargetFramework>net10.0</TargetFramework>
       <IsPackable>false</IsPackable>
       <GenerateRuntimeConfigurationFiles>true</GenerateRuntimeConfigurationFiles>
     </PropertyGroup>
     <ItemGroup>
       <ProjectReference Include="..\HarnessSample.Tests\HarnessSample.Tests.csproj" />
       <ProjectReference Include="..\..\src\HarnessSample.Web.Host\HarnessSample.Web.Host.csproj" />
     </ItemGroup>
     <ItemGroup>
       <PackageReference Include="Microsoft.NET.Test.Sdk" Version="17.14.2" />
       <PackageReference Include="Shouldly" Version="4.3.0" />
       <PackageReference Include="Microsoft.AspNetCore.TestHost" Version="10.0.16" />
       <PackageReference Include="Microsoft.EntityFrameworkCore.InMemory" Version="9.0.23" />
       <PackageReference Include="xunit" Version="2.9.3" />
       <PackageReference Include="xunit.runner.visualstudio" Version="3.1.5">
         <PrivateAssets>all</PrivateAssets>
         <IncludeAssets>runtime; build; native; contentfiles; analyzers</IncludeAssets>
       </PackageReference>
     </ItemGroup>
   </Project>
   ```

   With `RestorePackagesWithLockFile` on, commit the project's new `packages.lock.json` too.
2. Copy the five `.cs` files, change the namespaces, and point the host at your Web.Host project
   and its `Startup` (the sample's `Startup.AddAbp` is `protected virtual` so a test host can swap
   the database; make yours the same).
3. Keep one host per test project. ASP.NET Boilerplate keeps process-wide state, so every class
   here joins one xUnit collection (`IntegrationHostCollection`) and shares one host. A test that
   needs `AbpIntegratedTestBase` (like the security examples) goes in another project, which runs
   in its own process.
4. Mark each of your own critical-path tests with the trait, and list the paths in
   `.harness/app.yml`. For the sample app:

   ```yaml
   critical_paths:
     - name: sign-in
       files: ["src/**/TokenAuthController.cs"]
       contains: ["Authenticate"]
       example: examples/integration-tests/SignInTests.cs
     - name: tenant-resolution
       files: ["src/**/*CoreModule.cs"]
       contains: ["MultiTenancy\\.IsEnabled"]
       example: examples/integration-tests/TenantResolutionTests.cs
     - name: data-access
       files: ["src/**/EntityFrameworkCore/*DbContext.cs"]
       example: examples/integration-tests/DataAccessTests.cs
     - name: key-api
       files: ["src/**/Users/UserAppService.cs"]
       contains: ["AbpAuthorize"]
       example: examples/integration-tests/KeyApiTests.cs
   ```

## What the in-memory database proves, and what it does not

EF Core in-memory runs the LINQ queries and the global query filters (the tenant filter and
soft delete), the app's authentication, authorisation and tenant resolution, and the real request
pipeline. That is what these tests are about, and it needs no server and no secret.

It does not translate to SQL. Raw SQL, stored procedures, migrations, transactions, SQL Server
collation and query translation errors need a real SQL Server. For those, start a SQL Server
container for the test run (for example with Testcontainers, or a service container in the CI job),
give the database a name with `test` in it, and have the host refuse any other database (a
destination guard: in Production, Azure SQL, a server that is not the container, a name without
`test`), so a wrong setting can never point a test run at real data.

## Secrets

None are committed. `TestSecrets` in the sample's test base project generates the JWT signing key,
the pass phrase and the seeded admin password for each test run and passes them through the same
environment variables the app reads in Azure. The tests create their other users with a new random
password each time.

## Checked

Built and run against a copy of the sample app with the .NET 10 SDK container
(`mcr.microsoft.com/dotnet/sdk:10.0`): 12 tests pass. With the `[AbpAuthorize]` attribute removed
from the user service, the protected-API, forged-token and low-privilege tests fail as they should.
