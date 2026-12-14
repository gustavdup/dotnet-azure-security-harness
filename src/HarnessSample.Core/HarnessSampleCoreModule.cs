using Abp.Localization;
using Abp.Modules;
using Abp.Reflection.Extensions;
using Abp.Runtime.Security;
using Abp.Timing;
using Abp.Zero;
using Abp.Zero.Configuration;
using HarnessSample.Authorization.Roles;
using HarnessSample.Authorization.Users;
using HarnessSample.Configuration;
using HarnessSample.Localization;
using HarnessSample.MultiTenancy;
using HarnessSample.Timing;

namespace HarnessSample;

[DependsOn(typeof(AbpZeroCoreModule))]
public class HarnessSampleCoreModule : AbpModule
{
    public override void PreInitialize()
    {
        Configuration.Auditing.IsEnabledForAnonymousUsers = true;

        // Declare entity types
        Configuration.Modules.Zero().EntityTypes.Tenant = typeof(Tenant);
        Configuration.Modules.Zero().EntityTypes.Role = typeof(Role);
        Configuration.Modules.Zero().EntityTypes.User = typeof(User);

        HarnessSampleLocalizationConfigurer.Configure(Configuration.Localization);

        // Enable this line to create a multi-tenant application.
        Configuration.MultiTenancy.IsEnabled = HarnessSampleConsts.MultiTenancyEnabled;

        // Configure roles
        AppRoleConfig.Configure(Configuration.Modules.Zero().RoleManagement);

        Configuration.Settings.Providers.Add<AppSettingProvider>();

        Configuration.Localization.Languages.Add(new LanguageInfo("fa", "فارسی", "famfamfam-flags ir"));

        // The pass phrase comes from Key Vault through the environment. Outside Production a
        // per-process random value keeps local runs working; Production refuses to start without it.
        var passPhrase = string.IsNullOrEmpty(HarnessSampleConsts.DefaultPassPhrase)
            ? EphemeralSecrets.PassPhrase
            : HarnessSampleConsts.DefaultPassPhrase;
        Configuration.Settings.SettingEncryptionConfiguration.DefaultPassPhrase = passPhrase;
        SimpleStringCipher.DefaultPassPhrase = passPhrase;
    }

    public override void Initialize()
    {
        IocManager.RegisterAssemblyByConvention(typeof(HarnessSampleCoreModule).GetAssembly());
    }

    public override void PostInitialize()
    {
        IocManager.Resolve<AppTimes>().StartupTime = Clock.Now;
    }
}
