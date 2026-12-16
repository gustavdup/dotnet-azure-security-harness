# Example security tests

These four tests were written for the sample ASP.NET Boilerplate app that the harness was first
tested on. They are **models**, not a test suite for your app: read them, then write your own
against your app. Do not copy them unchanged; they reference the sample app's namespaces, base
classes (`HarnessSampleTestBase`) and helpers that are not in this folder.

| File | What it proves |
| --- | --- |
| `UnauthenticatedRejectionTests.cs` | Every remotely callable endpoint requires a login unless it is on `anonymous-allowlist.txt` with a reason; a stale allowlist entry fails |
| `TenantIsolationTests.cs` | A user in tenant A cannot read tenant B's rows |
| `ConfigGuardTests.cs` | No committed configuration ships a template default (JWT key, pass phrase, admin password) |
| `ProductionExposureTests.cs` | Run as Production, the host exposes no developer-only surface (Swagger, job dashboard) |
| `anonymous-allowlist.txt` | The allowlist format `UnauthenticatedRejectionTests` reads: one `Type.Method # reason` per line. Each line needs an active PR-05 entry in suppressions.yml (owner, reason, expiry), or HX-SUPPRESS fails |

**Why they are not compiled here.** They need the sample app (ABP modules, Entity Framework,
seeded tenants), which is not in this repo. The harness's own fixture (`fixture-app/`) has
small working versions of the login, config and production tests for a minimal API
(`fixture-app/test/Fixture.SecurityTests/`); pr-gate runs those on every pull request here, so the
PR-06-SEC path is tested end to end. The tenant isolation test needs a multi-tenant data model and has no fixture version.

## How the harness finds and judges your security tests (PR-06-SEC)

- Put them in a test project whose `.csproj` name matches `security_test_projects` in
  `.harness/app.yml` (defaults `*.SecurityTests` and `*.ProductionExposureTests`). `test_globs`
  says where test projects are; the project must be in the solution named there.
- Every test method in those projects counts (xUnit, NUnit and MSTest attributes); there is nothing to register.
- A failed test fails PR-06-SEC and so the "Final verdict".
- A skipped or not-run test is a **FAIL**, never a pass.
- A crash or a build error of the test project is **ERROR**, never a pass.
- No matching project is a **FAIL** (`no_security_tests_found`).
- Write the assertion message as the fix: the developer reads it in the pull request comment.

More: `harness/github/pr-gate/PR-06-SEC-security-tests/README.md`.
