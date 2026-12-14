using HarnessSample.Controllers;
using Microsoft.AspNetCore.Mvc;

namespace HarnessSample.Web.Host.Controllers
{
    // The template's anonymous TestNotification demo action was removed: it let anyone publish
    // notifications to admin users.
    public class HomeController : HarnessSampleControllerBase
    {
        public IActionResult Index()
        {
            return Redirect("/swagger");
        }
    }
}
