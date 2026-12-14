using Abp.AspNetCore.Mvc.Controllers;
using Abp.IdentityFramework;
using Microsoft.AspNetCore.Identity;

namespace HarnessSample.Controllers
{
    public abstract class HarnessSampleControllerBase : AbpController
    {
        protected HarnessSampleControllerBase()
        {
            LocalizationSourceName = HarnessSampleConsts.LocalizationSourceName;
        }

        protected void CheckErrors(IdentityResult identityResult)
        {
            identityResult.CheckErrors(LocalizationManager);
        }
    }
}
