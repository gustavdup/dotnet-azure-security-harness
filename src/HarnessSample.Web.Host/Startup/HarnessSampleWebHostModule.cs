using Abp.Modules;
using Abp.Reflection.Extensions;
using HarnessSample.Configuration;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.Configuration;

namespace HarnessSample.Web.Host.Startup
{
    [DependsOn(
       typeof(HarnessSampleWebCoreModule))]
    public class HarnessSampleWebHostModule : AbpModule
    {
        private readonly IWebHostEnvironment _env;
        private readonly IConfigurationRoot _appConfiguration;

        public HarnessSampleWebHostModule(IWebHostEnvironment env)
        {
            _env = env;
            _appConfiguration = env.GetAppConfiguration();
        }

        public override void Initialize()
        {
            IocManager.RegisterAssemblyByConvention(typeof(HarnessSampleWebHostModule).GetAssembly());
        }
    }
}
