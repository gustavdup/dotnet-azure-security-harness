// ------------------------------------------------------------------------------------------------
// EXAMPLE SECURITY TEST LowPrivilegeUserTests (low-privilege user). Not compiled or run in this repo
// (see README.md in this folder).
//
// What it proves: a signed-in user with no roles (so no permissions) cannot use the services that
// need a permission: list or create users, create roles, manage tenants. A control call proves the
// user is signed in, so each refusal is about the permission, not the login.
//
// It was written for the sample ASP.NET Boilerplate app the harness was first tested on, so its
// namespaces, base classes and assemblies are that app's. Use it as a model, do not copy it unchanged.
//
// How the harness finds it (check PR-06-SEC): any test project in the solution named in
// .harness/app.yml whose .csproj name matches `security_test_projects` (default `*.SecurityTests`,
// `*.ProductionExposureTests`). A failed, skipped or not-run test fails PR-06-SEC.
// ------------------------------------------------------------------------------------------------

using Abp.Authorization;
using Abp.MultiTenancy;
using Abp.Runtime.Session;
using HarnessSample.Authorization.Users;
using HarnessSample.MultiTenancy;
using HarnessSample.MultiTenancy.Dto;
using HarnessSample.Roles;
using HarnessSample.Roles.Dto;
using HarnessSample.Sessions;
using HarnessSample.Tests;
using HarnessSample.Users;
using HarnessSample.Users.Dto;
using Shouldly;
using System;
using System.Threading.Tasks;
using Xunit;

namespace HarnessSample.SecurityTests;

/// <summary>A user with no roles is refused by every service that needs a permission.</summary>
[Trait("Harness", "critical:authorisation")]
public class LowPrivilegeUserTests : HarnessSampleTestBase
{
    private readonly string _userName;

    public LowPrivilegeUserTests()
    {
        // Created as the admin screens create users, with no roles; then signed in as that user.
        var tenantId = AbpSession.GetTenantId();
        _userName = "lowpriv." + Guid.NewGuid().ToString("N")[..8];
        WithUnitOfWork(() =>
        {
            var userManager = Resolve<UserManager>();
            userManager.InitializeOptionsAsync(tenantId).GetAwaiter().GetResult();
            var user = new User
            {
                TenantId = tenantId,
                UserName = _userName,
                Name = "Low",
                Surname = "Privilege",
                EmailAddress = _userName + "@example.com",
                IsEmailConfirmed = true,
                IsActive = true,
            };
            userManager.CreateAsync(user, "Aa1!" + Guid.NewGuid().ToString("N")[..20]).GetAwaiter().GetResult()
                .Succeeded.ShouldBeTrue();
        });

        LoginAsTenant(AbpTenantBase.DefaultTenantName, _userName);
    }

    [Fact]
    public async Task low_privilege_user_is_signed_in()
    {
        var session = await Resolve<ISessionAppService>().GetCurrentLoginInformations();
        session.User.ShouldNotBeNull();
        session.User.UserName.ShouldBe(_userName);
    }

    [Fact]
    public async Task low_privilege_user_cannot_list_users()
    {
        await Should.ThrowAsync<AbpAuthorizationException>(
            () => Resolve<IUserAppService>().GetAllAsync(new PagedUserResultRequestDto { MaxResultCount = 10 }),
            "a user without the Users permission listed users");
    }

    [Fact]
    public async Task low_privilege_user_cannot_create_a_user()
    {
        await Should.ThrowAsync<AbpAuthorizationException>(
            () => Resolve<IUserAppService>().CreateAsync(new CreateUserDto
            {
                UserName = "made.by.lowpriv",
                Name = "Made",
                Surname = "ByLowPriv",
                EmailAddress = "made.by.lowpriv@example.com",
                IsActive = true,
                Password = "Aa1!" + Guid.NewGuid().ToString("N")[..20],
                RoleNames = new[] { "Admin" },
            }),
            "a user without the Users permission created a user (and could make it an admin)");
    }

    [Fact]
    public async Task low_privilege_user_cannot_create_a_role()
    {
        await Should.ThrowAsync<AbpAuthorizationException>(
            () => Resolve<IRoleAppService>().CreateAsync(new CreateRoleDto
            {
                Name = "made-by-lowpriv",
                DisplayName = "Made by low privilege",
                GrantedPermissions = new() { "Pages.Users" },
            }),
            "a user without the Roles permission created a role");
    }

    [Fact]
    public async Task low_privilege_user_cannot_manage_tenants()
    {
        await Should.ThrowAsync<AbpAuthorizationException>(
            () => Resolve<ITenantAppService>().GetAllAsync(new PagedTenantResultRequestDto { MaxResultCount = 10 }),
            "a tenant user listed the tenants");
    }
}
