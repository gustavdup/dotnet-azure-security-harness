using Abp.Domain.Entities;
using HarnessSample.Authorization.Users;
using HarnessSample.EntityFrameworkCore.Seed.Tenants;
using HarnessSample.MultiTenancy;
using HarnessSample.Tests;
using HarnessSample.Users;
using HarnessSample.Users.Dto;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Shouldly;
using System.Linq;
using System.Threading.Tasks;
using Xunit;

namespace HarnessSample.SecurityTests;

/// <summary>
/// T02: a session in tenant A cannot read tenant B's rows through the application services.
/// Two tenants are seeded, each with a marker user; tenant A's admin then queries UserAppService.
/// </summary>
public class T02_TenantIsolationTests : HarnessSampleTestBase
{
    private const string TenantAMarker = "tenant-a.marker";
    private const string TenantBMarker = "tenant-b.marker";

    private readonly IUserAppService _userAppService;
    private readonly int _tenantAId;
    private readonly long _tenantBMarkerId;

    public T02_TenantIsolationTests()
    {
        _userAppService = Resolve<IUserAppService>();

        // Tenant A is the seeded Default tenant. Tenant B is created here with its own roles and admin.
        _tenantAId = UsingDbContext(null, context => context.Tenants.Single(t => t.TenancyName == "Default").Id);
        var tenantBId = UsingDbContext(null, context =>
        {
            var tenant = new Tenant("tenant-b", "Tenant B");
            context.Tenants.Add(tenant);
            context.SaveChanges();
            return tenant.Id;
        });

        UsingDbContext(tenantBId, context => new TenantRoleAndUserBuilder(context, tenantBId).Create());

        AddUser(_tenantAId, TenantAMarker);
        _tenantBMarkerId = AddUser(tenantBId, TenantBMarker);

        LoginAsDefaultTenantAdmin();
    }

    [Fact]
    public async Task T02_tenant_A_GetAll_does_not_return_tenant_B_users()
    {
        var result = await _userAppService.GetAllAsync(new PagedUserResultRequestDto { MaxResultCount = 1000 });

        result.Items.ShouldContain(u => u.UserName == TenantAMarker);
        result.Items.ShouldNotContain(u => u.UserName == TenantBMarker, "tenant A read tenant B's marker user");

        var tenantAUserCount = UsingDbContext(null, context => context.Users.IgnoreQueryFilters().Count(u => u.TenantId == _tenantAId && !u.IsDeleted));
        result.TotalCount.ShouldBe(tenantAUserCount, "the total count includes users from other tenants");
    }

    [Fact]
    public async Task T02_tenant_A_Get_by_id_cannot_load_tenant_B_user()
    {
        await Should.ThrowAsync<EntityNotFoundException>(
            () => _userAppService.GetAsync(new Abp.Application.Services.Dto.EntityDto<long>(_tenantBMarkerId)));
    }

    private long AddUser(int tenantId, string userName)
    {
        return UsingDbContext(tenantId, context =>
        {
            var user = new User
            {
                TenantId = tenantId,
                UserName = userName,
                Name = userName,
                Surname = "Marker",
                EmailAddress = userName + "@example.com",
                IsActive = true,
                IsEmailConfirmed = true,
            };
            user.Password = new PasswordHasher<User>().HashPassword(user, TestSecrets.AdminPassword);
            user.SetNormalizedNames();
            context.Users.Add(user);
            context.SaveChanges();
            return user.Id;
        });
    }
}
