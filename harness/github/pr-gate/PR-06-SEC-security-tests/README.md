# Security tests: what they are and how to write your own

## Read this first

The four example tests in [`examples/security-tests/`](../../../../examples/security-tests/) (`UnauthenticatedRejectionTests`, `TenantIsolationTests`, `ConfigGuardTests`, `ProductionExposureTests`) were written for the **sample app** that was built to prove the harness works. They are models, not a finished set for your app: write your own against your app, do not copy them unchanged. Small working versions of the login, config and production tests run against the harness fixture (`fixture-app/test/Fixture.SecurityTests/`).

Your app is ASP.NET Zero, not the free template the sample uses. Project names, startup, defaults and endpoints differ. So you will either port these four to your app, or write your own. You can add as many of your own security tests as you want. The harness needs nothing extra to pick them up.

## How the harness runs them

The security tests run in their own PR gate job, **"Security tests (access, tenants, secrets)"**, as check **PR-06-SEC**. The rule is simple:

**To add a security test, put it in any test project whose name ends in `.SecurityTests`, or add your pattern to `security_test_projects` in the settings folder's `app.yml` (`.harness/app.yml`).**

- The job runs every test project in the solution whose name (the `.csproj` file name) matches a pattern in `security_test_projects` in the settings folder's `app.yml` (`.harness/app.yml`). The defaults are `*.SecurityTests` and `*.ProductionExposureTests`. Matching ignores case.
- Every test method in those projects counts: any method with an attribute whose name ends in `Fact`, `Theory`, `Test`, `TestCase` or `TestMethod` (xUnit, NUnit, MSTest, and custom ones derived from them). There is no list to register a test in.
- All other test projects run in the build job as **PR-06** (unit tests).
- Any failed test fails PR-06-SEC. The job turns red and PR-06-SEC fails the "Final verdict".
- A skipped test is not a pass. Any skipped or not-run test fails PR-06-SEC: fix the test (or the code) rather than skipping it.
- A deleted security test is not a pass either. On a pull request the gate compares the security tests in the source (each test method, as `Class.Method`: any attribute ending in `Fact`, `Theory`, `Test`, `TestCase` or `TestMethod`) and the security test projects with the base commit. One that is gone fails PR-06-SEC with `security_test_removed`, naming it. A removal that is wanted needs an approved, dated `PR-06-SEC` entry in `suppressions.yml` (finding: the `Class.Method` or the project name; `approved_by` someone other than the owner), so the security owner reviews it. A unit test project that disappears fails PR-06 the same way (`unit_test_project_removed`).
- A project whose name matches the patterns is a security test project even when its Test SDK reference comes from a shared props file. If it produces no test results, PR-06-SEC fails.
- If no project matches the patterns, PR-06-SEC fails with `no_security_tests_found`. It never passes with no security tests.
- The job builds the security test projects itself, with NuGet Audit off. So a vulnerable package (PR-01) or a red build job never stops the security tests.
- Each failed test shows as an annotation on the job, with the file and line from the stack trace. The verdict summary lists every failed test under PR-06-SEC. Annotations and the summary name the test only.
- The pull request comment shows each failed test with its name, the first 300 characters of its assertion message, and the file and line. Values that look like secrets are replaced with `[redacted]` (see `harness/README.md#reading-the-results`).
- So give tests names that say what went wrong (for example `tenant_A_cannot_load_tenant_B_invoice`), and write the assertion message as the fix instruction (next section).

## Write the assertion message as the fix

The developer reads your assertion message in the pull request comment, so say what to do, not only what went wrong. With Shouldly, pass the message as the last argument:

```csharp
notAuthorised.ShouldBeEmpty(
    "These methods can be called without logging in. Add [AbpAuthorize(...)] to the method or class, " +
    "or add it to Security/anonymous-allowlist.txt with a reason and an active PR-05 entry in .harness/suppressions.yml.");
```

Never put a secret in the message, and do not compare against a secret value in a way that prints it (for example `passPhrase.ShouldNotBe("the-real-value")` prints the value). Compare a hash, or assert that the value is empty.

## Adding a fix hint (optional)

Your tests need no hint: the comment shows the test name and assertion message, and the fallback "See the test's message; fix the code or the test". To add an extra hint, add a line under `tests:` in `harness/config/fix-hints.yml`, keyed by the test name or a prefix of it (`Class.Method` or `Method`; the longest match wins):

```yaml
tests:
  InvoicePermissionTests.: "Add [AbpAuthorize(PermissionNames.Pages_Invoices_Export)] to the export method."
```

Hints for scanner findings work the same way under `rules:` (Gitleaks, Semgrep and Checkov rule ids, analyser codes such as CA2100, NuGet codes such as NU1903). A key ending in `*` matches by prefix. The file is harness config, so a change is reviewed through CODEOWNERS.

So adding a check is the same as adding any unit or integration test. Keep security tests in their own project (for example `test/YourApp.SecurityTests`) so they are easy to find and run in the right job. If your project has another name, add a pattern for it to `security_test_projects` rather than renaming it. That change is reviewed through CODEOWNERS, like any harness config.

## The four example tests

### Login required on every endpoint (`UnauthenticatedRejectionTests`)

- **What it catches:** an app service or controller method that anyone can call without logging in.
- **How it works:** reflection. It lists every public method that ABP exposes as an API (application services, controllers) and checks each has `[AbpAuthorize]` (on the method or class) or `[AbpAllowAnonymous]`. Methods that are meant to be public go on `Security/anonymous-allowlist.txt`, one per line, with a reason. A second test fails if the allowlist names a method that no longer exists. When `.harness/app.yml` names the file (`anonymous_allowlist_file`), PR-05 drops every method listed there, so each line also needs an active PR-05 entry in `.harness/suppressions.yml` (`finding: Namespace.Class.Method`, `approved_by`, up to 365 days); a line without one fails HX-SUPPRESS (`harness/README.md#suppressions`).
- **Why it is cheap to keep:** new services are found automatically. No work per feature.
- **To port:** change the list of assemblies it scans to your `*.Application`, `*.Web.Core`, `*.Web.Host` and `*.Web.Mvc` assemblies. Build your own allowlist (login, register, password reset and so on).
- **Limit:** it checks that a permission attribute is there, not that it is the right permission.

### Tenants kept apart (`TenantIsolationTests`)

- **What it catches:** a query that lets tenant A read tenant B's data (for example the tenant filter switched off, or a raw SQL query without `TenantId`).
- **How it works:** an integration test. It seeds two tenants with one record each, logs in as a user of tenant A, then calls the real app service: "get all" must not return B's record, and "get by id" with B's id must fail.
- **To port:** use your own test base (ASP.NET Zero ships one in its test project). Write one test pair per important entity: customers, documents, invoices, anything sensitive. Add a pair when you add such an entity.
- **Limit:** it does not cover users inside the same tenant (see "Tests to add" below).

### No default keys or passwords (`ConfigGuardTests`)

- **What it catches:** template defaults left in: the JWT signing key in `appsettings*.json`, the default pass phrase in code, the template admin password in seed data.
- **How it works:** reads the committed config files and the seed code, and compares against known template defaults and "a key must not be committed at all" rules.
- **To port:** point it at your config files and seed classes, and use ASP.NET Zero's defaults (for example the `123qwe` admin password, and the pass phrase and key names in your template version).

### Nothing exposed in production (`ProductionExposureTests`)

- **What it catches:** developer tools reachable in production: Swagger, the Hangfire dashboard.
- **How it works:** starts the web host in memory in `Production` mode and requests each path. Anything other than 401, 403 or 404 fails.
- **To port:** use your host's startup. Add your extra paths: health checks UI, GraphQL (if used), any admin or diagnostics pages.
- **After deploy:** this is the before-deploy layer. An UptimeRobot keyword monitor on production is the after-deploy layer (see `harness/docs/SETUP-GUIDE.md` section 1.11 and `harness/README.md#alert-routes`).

## Porting estimate

About 1 to 2 days, once, by someone who knows the codebase. After that, the login, config and production tests need almost no upkeep. The tenant test grows as you add sensitive entities.

## Tests to add yourselves

These depend on your features, so only your team can write them:

- **Wrong permission:** a user without permission X is refused by the endpoint that needs X. One test per sensitive endpoint.
- **Same-tenant access:** user A cannot read or change user B's private record in the same tenant (for example by changing an id in the URL).
- **Input handling:** file uploads reject the wrong type and size; anything that builds SQL or file paths from input is safe.
- **Business rules with money or data export:** only the right roles can approve, export or delete.

A simple rule for the team: **any new endpoint that handles sensitive data gets a test that a user without the right permission is refused.** Code review can check for it.

## Template

```csharp
public class InvoicePermissionTests : YourAppTestBase
{
    [Fact]
    public async Task user_without_invoice_permission_cannot_export_invoices()
    {
        LoginAsTenantUserWithoutPermission("Pages.Invoices.Export");
        var service = Resolve<IInvoiceAppService>();

        await Should.ThrowAsync<AbpAuthorizationException>(() => service.ExportAsync(new ExportInput()));
    }
}
```

`LoginAsTenantUserWithoutPermission` is a helper you write once in your test base.
