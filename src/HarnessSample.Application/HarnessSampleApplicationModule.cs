using Abp.AutoMapper;
using Abp.Modules;
using Abp.Reflection.Extensions;
using HarnessSample.Authorization;

namespace HarnessSample;

[DependsOn(
    typeof(HarnessSampleCoreModule),
    typeof(AbpAutoMapperModule))]
public class HarnessSampleApplicationModule : AbpModule
{
    public override void PreInitialize()
    {
        Configuration.Authorization.Providers.Add<HarnessSampleAuthorizationProvider>();
    }

    public override void Initialize()
    {
        var thisAssembly = typeof(HarnessSampleApplicationModule).GetAssembly();

        IocManager.RegisterAssemblyByConvention(thisAssembly);

        Configuration.Modules.AbpAutoMapper().Configurators.Add(
            // Scan the assembly for classes which inherit from AutoMapper.Profile
            cfg => cfg.AddMaps(thisAssembly)
        );
    }
}
