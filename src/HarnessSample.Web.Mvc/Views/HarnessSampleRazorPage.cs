using Abp.AspNetCore.Mvc.Views;
using Abp.Runtime.Session;
using Microsoft.AspNetCore.Mvc.Razor.Internal;

namespace HarnessSample.Web.Views;

public abstract class HarnessSampleRazorPage<TModel> : AbpRazorPage<TModel>
{
    [RazorInject]
    public IAbpSession AbpSession { get; set; }

    protected HarnessSampleRazorPage()
    {
        LocalizationSourceName = HarnessSampleConsts.LocalizationSourceName;
    }
}
