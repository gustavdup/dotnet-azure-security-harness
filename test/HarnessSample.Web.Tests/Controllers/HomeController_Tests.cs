using HarnessSample.Models.TokenAuth;
using HarnessSample.Web.Controllers;
using Shouldly;
using System.Threading.Tasks;
using Xunit;

namespace HarnessSample.Web.Tests.Controllers;

public class HomeController_Tests : HarnessSampleWebTestBase
{
    [Fact]
    public async Task Index_Test()
    {
        await AuthenticateAsync(null, new AuthenticateModel
        {
            UserNameOrEmailAddress = "admin",
            Password = HarnessSample.Tests.TestSecrets.AdminPassword
        });

        //Act
        var response = await GetResponseAsStringAsync(
            GetUrl<HomeController>(nameof(HomeController.Index))
        );

        //Assert
        response.ShouldNotBeNullOrEmpty();
    }
}