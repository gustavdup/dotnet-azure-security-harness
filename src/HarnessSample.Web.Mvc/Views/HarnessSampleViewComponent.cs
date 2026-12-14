using Abp.AspNetCore.Mvc.ViewComponents;

namespace HarnessSample.Web.Views;

public abstract class HarnessSampleViewComponent : AbpViewComponent
{
    protected HarnessSampleViewComponent()
    {
        LocalizationSourceName = HarnessSampleConsts.LocalizationSourceName;
    }
}
