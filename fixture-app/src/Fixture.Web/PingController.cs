using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace Fixture.Web;

/// <summary>Lane 3 test only: an action without an HTTP verb attribute (CA5395, a warned check).</summary>
[Authorize]
public class PingController : Controller
{
    public IActionResult Index() => Ok("pong");
}
