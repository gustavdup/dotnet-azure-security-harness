using Abp.Zero.EntityFrameworkCore;
using HarnessSample.Authorization.Roles;
using HarnessSample.Authorization.Users;
using HarnessSample.MultiTenancy;
using Microsoft.EntityFrameworkCore;

namespace HarnessSample.EntityFrameworkCore;

public class HarnessSampleDbContext : AbpZeroDbContext<Tenant, Role, User, HarnessSampleDbContext>
{
    /* Define a DbSet for each entity of the application */

    public HarnessSampleDbContext(DbContextOptions<HarnessSampleDbContext> options)
        : base(options)
    {
    }
}
