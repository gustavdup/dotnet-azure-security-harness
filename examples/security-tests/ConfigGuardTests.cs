// ------------------------------------------------------------------------------------------------
// EXAMPLE SECURITY TEST ConfigGuardTests (no template secrets in config). Not compiled or run in this repo (see README.md in this folder).
//
// What it proves: no committed configuration ships a template default: no JWT signing key in appsettings,
// no template pass phrase, no template admin password. It names those public template values on purpose.
//
// It was written for the sample ASP.NET Boilerplate app the harness was first tested on, so its
// namespaces, base classes and assemblies are that app's. Use it as a model: write your own test
// against your app, do not copy it unchanged.
//
// How the harness finds it (check PR-06-SEC): any test project in the solution named in
// .harness/app.yml whose .csproj name matches `security_test_projects` (default `*.SecurityTests`,
// `*.ProductionExposureTests`); `test_globs` limits where test projects are looked for.
// Result rules: a failed test fails PR-06-SEC; a skipped or not-run test is a FAIL; a crash or a
// build error of the test project is ERROR/INFRA (never a pass); no matching project is a FAIL
// (no_security_tests_found).
// ------------------------------------------------------------------------------------------------

using Abp.Authorization.Users;
using HarnessSample.Authorization.Users;
using HarnessSample.Tests;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Shouldly;
using System;
using System.IO;
using System.Linq;
using System.Text.Json;
using Xunit;

namespace HarnessSample.SecurityTests;

/// <summary>
/// configuration guards. Each fact maps to one class of template default that must never ship.
/// The checks look at values, not comments.
/// </summary>
public class ConfigGuardTests : HarnessSampleTestBase
{
    // Public values from the ABP startup template.
    private static readonly string[] TemplatePassPhrases = { "gsKxGZ012HLL3MI5", "{{DEFAULT_PASS_PHRASE_HERE}}" };
    private static readonly string[] TemplateAdminPasswords = { "123qwe" };

    [Fact]
    public void no_committed_appsettings_has_a_jwt_security_key()
    {
        var files = Directory.EnumerateFiles(SecurityTestSetup.RepoRoot, "appsettings*.json", SearchOption.AllDirectories)
            .Where(f => !IsBuildOutput(f))
            .ToList();

        files.ShouldNotBeEmpty();

        var options = new JsonDocumentOptions { CommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true };
        var offenders = files.Where(file =>
        {
            using var doc = JsonDocument.Parse(File.ReadAllText(file), options);
            return doc.RootElement.TryGetProperty("Authentication", out var auth) &&
                   auth.TryGetProperty("JwtBearer", out var jwt) &&
                   jwt.TryGetProperty("SecurityKey", out var key) &&
                   key.ValueKind == JsonValueKind.String &&
                   !string.IsNullOrWhiteSpace(key.GetString());
        }).Select(f => Path.GetRelativePath(SecurityTestSetup.RepoRoot, f)).ToList();

        offenders.ShouldBeEmpty("Authentication:JwtBearer:SecurityKey must be empty in committed files; it comes from Key Vault");
    }

    [Fact]
    public void pass_phrase_is_not_a_template_default_or_hard_coded()
    {
        TemplatePassPhrases.ShouldNotContain(HarnessSampleConsts.DefaultPassPhrase);

        // The test host supplies the pass phrase through the environment, as App Service does.
        // If the constant does not match it, the value is hard-coded in source.
        HarnessSampleConsts.DefaultPassPhrase.ShouldBe(
            Environment.GetEnvironmentVariable(HarnessSampleConsts.PassPhraseEnvironmentVariable),
            "HarnessSampleConsts.DefaultPassPhrase must come from the environment, not from source");
    }

    [Fact]
    public void seeded_admin_users_do_not_use_the_template_password()
    {
        var admins = UsingDbContext(null, context => context.Users.IgnoreQueryFilters()
            .Where(u => u.UserName == AbpUserBase.AdminUserName)
            .ToList());

        admins.Count.ShouldBeGreaterThanOrEqualTo(2, "expected the host admin and the Default tenant admin");

        var hasher = new PasswordHasher<User>();
        foreach (var admin in admins)
        {
            foreach (var templatePassword in TemplateAdminPasswords)
            {
                hasher.VerifyHashedPassword(admin, admin.Password, templatePassword)
                    .ShouldBe(PasswordVerificationResult.Failed,
                        $"admin of tenant {admin.TenantId?.ToString() ?? "host"} was seeded with the template password");
            }
        }

        var seedFolder = Path.Combine(SecurityTestSetup.RepoRoot, "src", "HarnessSample.EntityFrameworkCore", "EntityFrameworkCore", "Seed");
        var seedSources = Directory.EnumerateFiles(seedFolder, "*.cs", SearchOption.AllDirectories)
            .Where(f => TemplateAdminPasswords.Any(p => File.ReadAllText(f).Contains("\"" + p + "\"")))
            .ToList();
        seedSources.ShouldBeEmpty("seed code contains a template password literal");
    }

    private static bool IsBuildOutput(string path)
    {
        var sep = Path.DirectorySeparatorChar;
        return path.Contains(sep + "bin" + sep) || path.Contains(sep + "obj" + sep) || path.Contains(sep + "node_modules" + sep);
    }
}
