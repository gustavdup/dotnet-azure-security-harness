using Abp.Modules;
using Abp.Reflection.Extensions;
using HarnessSample.Configuration;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.Configuration;

namespace HarnessSample.Web.Startup;

[DependsOn(typeof(HarnessSampleWebCoreModule))]
public class HarnessSampleWebMvcModule : AbpModule
{
    private readonly IWebHostEnvironment _env;
    private readonly IConfigurationRoot _appConfiguration;

    public HarnessSampleWebMvcModule(IWebHostEnvironment env)
    {
        _env = env;
        _appConfiguration = env.GetAppConfiguration();
    }

    public override void PreInitialize()
    {
        Configuration.Navigation.Providers.Add<HarnessSampleNavigationProvider>();
    }

    public override void Initialize()
    {
        IocManager.RegisterAssemblyByConvention(typeof(HarnessSampleWebMvcModule).GetAssembly());
    }
}
