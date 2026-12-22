// ------------------------------------------------------------------------------------------------
// EXAMPLE SECURITY TEST AccountLockoutTests (account lockout). Not compiled or run in this repo (see
// README.md in this folder).
//
// What it proves: account lockout is on, and a user created the normal way is locked out after the
// allowed number of wrong passwords, so the right password is then refused too (password guessing
// stops). The numbers come from the app's settings, not from this test.
//
// It was written for the sample ASP.NET Boilerplate app the harness was first tested on, so its
// namespaces, base classes and assemblies are that app's. Use it as a model, do not copy it unchanged.
//
// How the harness finds it (check PR-06-SEC): any test project in the solution named in
// .harness/app.yml whose .csproj name matches `security_test_projects` (default `*.SecurityTests`,
// `*.ProductionExposureTests`). A failed, skipped or not-run test fails PR-06-SEC.
// ------------------------------------------------------------------------------------------------

using Abp.Authorization;
using Abp.Configuration;
using Abp.MultiTenancy;
using Abp.Runtime.Session;
using Abp.Zero.Configuration;
using HarnessSample.Authorization;
using HarnessSample.Authorization.Users;
using HarnessSample.Tests;
using Shouldly;
using System;
using System.Linq;
using System.Threading.Tasks;
using Xunit;

namespace HarnessSample.SecurityTests;

/// <summary>Lockout after repeated wrong passwords, with the app's own settings.</summary>
[Trait("Harness", "critical:account-lockout")]
public class AccountLockoutTests : HarnessSampleTestBase
{
    private const int MaxAttemptsCeiling = 10;

    private readonly LogInManager _logInManager;
    private readonly ISettingManager _settings;

    public AccountLockoutTests()
    {
        _logInManager = Resolve<LogInManager>();
        _settings = Resolve<ISettingManager>();
    }

    [Fact]
    public async Task lockout_is_on_and_allows_only_a_few_attempts()
    {
        var tenantId = AbpSession.GetTenantId();
        (await _settings.GetSettingValueForTenantAsync<bool>(AbpZeroSettingNames.UserManagement.UserLockOut.IsEnabled, tenantId))
            .ShouldBeTrue("account lockout is switched off: password guessing is not slowed down");

        var maxAttempts = await _settings.GetSettingValueForTenantAsync<int>(
            AbpZeroSettingNames.UserManagement.UserLockOut.MaxFailedAccessAttemptsBeforeLockout, tenantId);
        maxAttempts.ShouldBeInRange(1, MaxAttemptsCeiling, "too many wrong passwords are allowed before lockout");

        var lockoutSeconds = await _settings.GetSettingValueForTenantAsync<int>(
            AbpZeroSettingNames.UserManagement.UserLockOut.DefaultAccountLockoutSeconds, tenantId);
        lockoutSeconds.ShouldBeGreaterThanOrEqualTo(60, "the lockout ends too soon to slow down guessing");
    }

    [Fact]
    public async Task a_user_is_locked_out_after_the_allowed_wrong_passwords()
    {
        var tenantId = AbpSession.GetTenantId();
        var password = NewPassword();
        var userName = await CreateUserAsync(tenantId, password);
        var maxAttempts = await _settings.GetSettingValueForTenantAsync<int>(
            AbpZeroSettingNames.UserManagement.UserLockOut.MaxFailedAccessAttemptsBeforeLockout, tenantId);

        for (var attempt = 1; attempt <= maxAttempts; attempt++)
        {
            var wrong = await _logInManager.LoginAsync(userName, NewPassword(), AbpTenantBase.DefaultTenantName);
            wrong.Result.ShouldNotBe(AbpLoginResultType.Success, $"wrong password attempt {attempt} signed in");
        }

        var right = await _logInManager.LoginAsync(userName, password, AbpTenantBase.DefaultTenantName);
        right.Result.ShouldBe(AbpLoginResultType.LockedOut,
            $"after {maxAttempts} wrong passwords the right password still signs in: the account is not locked out");
    }

    [Fact]
    public async Task a_new_user_has_lockout_enabled()
    {
        var tenantId = AbpSession.GetTenantId();
        var userName = await CreateUserAsync(tenantId, NewPassword());
        var user = UsingDbContext(context => context.Users.Single(u => u.UserName == userName));
        user.IsLockoutEnabled.ShouldBeTrue("users are created with lockout switched off");
    }

    private async Task<string> CreateUserAsync(int tenantId, string password)
    {
        var userName = "lockout." + Guid.NewGuid().ToString("N")[..8];
        await WithUnitOfWorkAsync(async () =>
        {
            var userManager = Resolve<UserManager>();
            await userManager.InitializeOptionsAsync(tenantId);
            var user = new User
            {
                TenantId = tenantId,
                UserName = userName,
                Name = "Lockout",
                Surname = "Test",
                EmailAddress = userName + "@example.com",
                IsEmailConfirmed = true,
                IsActive = true,
            };
            (await userManager.CreateAsync(user, password)).Succeeded.ShouldBeTrue();
        });
        return userName;
    }

    // A password that meets the app's rules and its length limit, new for each call.
    private static string NewPassword() => "Aa1!" + Guid.NewGuid().ToString("N")[..20];
}
