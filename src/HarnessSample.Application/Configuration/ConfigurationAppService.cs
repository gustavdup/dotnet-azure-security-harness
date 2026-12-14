using Abp.Authorization;
using Abp.Runtime.Session;
using HarnessSample.Configuration.Dto;
using System.Threading.Tasks;

namespace HarnessSample.Configuration;

[AbpAuthorize]
public class ConfigurationAppService : HarnessSampleAppServiceBase, IConfigurationAppService
{
    public async Task ChangeUiTheme(ChangeUiThemeInput input)
    {
        await SettingManager.ChangeSettingForUserAsync(AbpSession.ToUserIdentifier(), AppSettingNames.UiTheme, input.Theme);
    }
}
