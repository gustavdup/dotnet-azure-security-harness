using Abp.MultiTenancy;
using HarnessSample.Authorization.Users;

namespace HarnessSample.MultiTenancy;

public class Tenant : AbpTenant<User>
{
    public Tenant()
    {
    }

    public Tenant(string tenancyName, string name)
        : base(tenancyName, name)
    {
    }
}
