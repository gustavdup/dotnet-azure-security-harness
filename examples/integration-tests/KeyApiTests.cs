// ------------------------------------------------------------------------------------------------
// EXAMPLE INTEGRATION TEST KeyApiTests (critical path: key-api). Not compiled or run in this repo
// (see README.md in this folder).
//
// What it proves: a key API (the user list) answers a signed-in user who holds its permission,
// and refuses a signed-in user without it (403, not 401: the token is good, the permission is not).
// The low-privilege user is created the way the app creates users, with no roles.
//
// The trait marks the test for the harness coverage check (critical_paths in .harness/app.yml).
// ------------------------------------------------------------------------------------------------

using HarnessSample.Tests;
using Shouldly;
using System.Net;
using System.Text.Json;
using System.Threading.Tasks;
using Xunit;

namespace HarnessSample.IntegrationTests;

[Collection(IntegrationHostCollection.Name)]
[Trait("Harness", "critical:key-api")]
public class KeyApiTests
{
    private const string UserListPath = "/api/services/app/User/GetAll?MaxResultCount=10";

    private readonly IntegrationTestHost _host;

    public KeyApiTests(IntegrationTestHost host)
    {
        _host = host;
    }

    [Fact]
    public async Task the_user_list_answers_a_user_with_the_permission()
    {
        var token = await _host.SignInAsync(_host.DefaultTenantId, "admin", TestSecrets.AdminPassword);
        using var client = _host.CreateClient(accessToken: token);

        using var response = await client.GetAsync(UserListPath);
        response.StatusCode.ShouldBe(HttpStatusCode.OK);
        var result = IntegrationTestHost.Result(await response.Content.ReadAsStringAsync());
        result.GetProperty("totalCount").GetInt32().ShouldBeGreaterThan(0);
        result.GetProperty("items").ValueKind.ShouldBe(JsonValueKind.Array);
    }

    [Fact]
    public async Task the_user_list_refuses_a_low_privilege_user()
    {
        var password = IntegrationTestHost.NewPassword();
        var userName = await _host.CreateUserWithoutRolesAsync(_host.DefaultTenantId, password);
        var token = await _host.SignInAsync(_host.DefaultTenantId, userName, password);
        using var client = _host.CreateClient(accessToken: token);

        // Control: the token is valid, so a refusal below is about the permission.
        using (var session = await client.GetAsync("/api/services/app/Session/GetCurrentLoginInformations"))
        {
            session.StatusCode.ShouldBe(HttpStatusCode.OK);
        }

        using var response = await client.GetAsync(UserListPath);
        response.StatusCode.ShouldBe(HttpStatusCode.Forbidden, "a user without the Users permission read the user list");
    }
}
