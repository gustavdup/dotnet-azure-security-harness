using Abp.AspNetCore;
using Abp.AspNetCore.TestBase;
using Abp.Modules;
using Abp.Reflection.Extensions;
using HarnessSample.EntityFrameworkCore;
using HarnessSample.Web.Startup;
using Microsoft.AspNetCore.Mvc.ApplicationParts;

namespace HarnessSample.Web.Tests;

[DependsOn(
    typeof(HarnessSampleWebMvcModule),
    typeof(AbpAspNetCoreTestBaseModule)
)]
public class HarnessSampleWebTestModule : AbpModule
{
    public HarnessSampleWebTestModule(HarnessSampleEntityFrameworkModule abpProjectNameEntityFrameworkModule)
    {
        abpProjectNameEntityFrameworkModule.SkipDbContextRegistration = true;
    }

    public override void PreInitialize()
    {
        Configuration.UnitOfWork.IsTransactional = false; //EF Core InMemory DB does not support transactions.
    }

    public override void Initialize()
    {
        IocManager.RegisterAssemblyByConvention(typeof(HarnessSampleWebTestModule).GetAssembly());
    }

    public override void PostInitialize()
    {
        IocManager.Resolve<ApplicationPartManager>()
            .AddApplicationPartsIfNotAddedBefore(typeof(HarnessSampleWebMvcModule).Assembly);
    }
}