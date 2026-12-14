using Abp.AspNetCore.Mvc.Authorization;
using HarnessSample.Controllers;
using Microsoft.AspNetCore.Mvc;

namespace HarnessSample.Web.Controllers;

[AbpMvcAuthorize]
public class AboutController : HarnessSampleControllerBase
{
    public ActionResult Index()
    {
        return View();
    }
}
