using Abp.Events.Bus;
using Abp.Modules;
using Abp.Reflection.Extensions;
using HarnessSample.Configuration;
using HarnessSample.EntityFrameworkCore;
using HarnessSample.Migrator.DependencyInjection;
using Castle.MicroKernel.Registration;
using Microsoft.Extensions.Configuration;

namespace HarnessSample.Migrator;

[DependsOn(typeof(HarnessSampleEntityFrameworkModule))]
public class HarnessSampleMigratorModule : AbpModule
{
    private readonly IConfigurationRoot _appConfiguration;

    public HarnessSampleMigratorModule(HarnessSampleEntityFrameworkModule abpProjectNameEntityFrameworkModule)
    {
        abpProjectNameEntityFrameworkModule.SkipDbSeed = true;

        _appConfiguration = AppConfigurations.Get(
            typeof(HarnessSampleMigratorModule).GetAssembly().GetDirectoryPathOrNull()
        );
    }

    public override void PreInitialize()
    {
        Configuration.DefaultNameOrConnectionString = _appConfiguration.GetConnectionString(
            HarnessSampleConsts.ConnectionStringName
        );

        Configuration.BackgroundJobs.IsJobExecutionEnabled = false;
        Configuration.ReplaceService(
            typeof(IEventBus),
            () => IocManager.IocContainer.Register(
                Component.For<IEventBus>().Instance(NullEventBus.Instance)
            )
        );
    }

    public override void Initialize()
    {
        IocManager.RegisterAssemblyByConvention(typeof(HarnessSampleMigratorModule).GetAssembly());
        ServiceCollectionRegistrar.Register(IocManager);
    }
}
