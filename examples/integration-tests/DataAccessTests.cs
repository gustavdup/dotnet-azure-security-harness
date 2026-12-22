// ------------------------------------------------------------------------------------------------
// EXAMPLE INTEGRATION TEST DataAccessTests (critical path: data-access). Not compiled or run in
// this repo (see README.md in this folder).
//
// What it proves: a typical EF Core query through the app's repository returns only the current
// tenant's rows (the tenant filter is on), and the rows it leaves out do exist (so an empty answer
// means "filtered", not "missing").
//
// Honest limits: EF Core in-memory runs the LINQ query and the global query filters, which is what
// this test is about. It does not translate to SQL, so raw SQL, stored procedures, migrations,
// transactions and SQL Server collation need a test SQL Server (see README.md).
//
// The trait marks the test for the harness coverage check (critical_paths in .harness/app.yml).
// ------------------------------------------------------------------------------------------------

using Abp.Domain.Repositories;
using Abp.Domain.Uow;
using HarnessSample.Authorization.Users;
using Microsoft.EntityFrameworkCore;
using Shouldly;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using Xunit;

namespace HarnessSample.IntegrationTests;

[Collection(IntegrationHostCollection.Name)]
[Trait("Harness", "critical:data-access")]
public class DataAccessTests
{
    private readonly IntegrationTestHost _host;

    public DataAccessTests(IntegrationTestHost host)
    {
        _host = host;
    }

    [Fact]
    public async Task a_user_query_returns_only_the_current_tenants_rows()
    {
        var otherUser = await _host.CreateUserWithoutRolesAsync(_host.OtherTenantId, IntegrationTestHost.NewPassword());

        var defaultTenantRows = await ActiveUsersAsync(_host.DefaultTenantId);
        defaultTenantRows.ShouldNotBeEmpty("the Default tenant should see its own users");
        defaultTenantRows.ShouldAllBe(u => u.TenantId == _host.DefaultTenantId, "the query returned another tenant's rows");
        defaultTenantRows.ShouldNotContain(u => u.UserName == otherUser, "the query returned another tenant's user");

        var otherTenantRows = await ActiveUsersAsync(_host.OtherTenantId);
        otherTenantRows.ShouldContain(u => u.UserName == otherUser);
    }

    [Fact]
    public async Task the_rows_left_out_exist_when_the_filter_is_switched_off()
    {
        var otherUser = await _host.CreateUserWithoutRolesAsync(_host.OtherTenantId, IntegrationTestHost.NewPassword());

        var unitOfWorkManager = _host.IocManager.Resolve<IUnitOfWorkManager>();
        var users = _host.IocManager.Resolve<IRepository<User, long>>();
        using var uow = unitOfWorkManager.Begin();
        using (unitOfWorkManager.Current.SetTenantId(_host.DefaultTenantId))
        {
            (await users.GetAll().AnyAsync(u => u.UserName == otherUser)).ShouldBeFalse("the tenant filter is off");

            using (unitOfWorkManager.Current.DisableFilter(AbpDataFilters.MayHaveTenant))
            {
                (await users.GetAll().AnyAsync(u => u.UserName == otherUser)).ShouldBeTrue(
                    "the test user was not saved, so the first check proved nothing");
            }
        }

        await uow.CompleteAsync();
    }

    /// <summary>The kind of query application code runs: filter, order, project, page.</summary>
    private async Task<List<UserRow>> ActiveUsersAsync(int tenantId)
    {
        var unitOfWorkManager = _host.IocManager.Resolve<IUnitOfWorkManager>();
        var users = _host.IocManager.Resolve<IRepository<User, long>>();
        using var uow = unitOfWorkManager.Begin();
        using (unitOfWorkManager.Current.SetTenantId(tenantId))
        {
            var rows = await users.GetAll()
                .Where(u => u.IsActive)
                .OrderBy(u => u.UserName)
                .Select(u => new UserRow(u.TenantId, u.UserName))
                .Take(1000)
                .ToListAsync();
            await uow.CompleteAsync();
            return rows;
        }
    }

    private sealed record UserRow(int? TenantId, string UserName);
}
