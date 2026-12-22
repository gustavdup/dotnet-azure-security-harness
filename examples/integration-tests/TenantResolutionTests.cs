// ------------------------------------------------------------------------------------------------
// EXAMPLE INTEGRATION TEST TenantResolutionTests (critical path: tenant-resolution). Not compiled
// or run in this repo (see README.md in this folder).
//
// What it proves: the app works out the tenant of a request the way it is meant to. Without a
// login the tenant header picks the tenant (no header is the host); once signed in, the tenant
// comes from the token, and a tenant header naming another tenant does not move the user there.
//
// The trait marks the test for the harness coverage check (critical_paths in .harness/app.yml).
// ------------------------------------------------------------------------------------------------

using HarnessSample.Tests;
using Shouldly;
using System.Net.Http;
using System.Text.Json;
using System.Threading.Tasks;
using Xunit;

namespace HarnessSample.IntegrationTests;

[Collection(IntegrationHostCollection.Name)]
[Trait("Harness", "critical:tenant-resolution")]
public class TenantResolutionTests
{
    private const string SessionPath = "/api/services/app/Session/GetCurrentLoginInformations";

    private readonly IntegrationTestHost _host;

    public TenantResolutionTests(IntegrationTestHost host)
    {
        _host = host;
    }

    [Fact]
    public async Task without_a_tenant_header_the_request_is_the_host()
    {
        using var client = _host.CreateClient();
        var session = await GetSessionAsync(client);
        session.GetProperty("tenant").ValueKind.ShouldBe(JsonValueKind.Null, "a request with no tenant was given a tenant");
    }

    [Fact]
    public async Task the_tenant_header_selects_the_tenant_before_sign_in()
    {
        using var client = _host.CreateClient(_host.OtherTenantId);
        var session = await GetSessionAsync(client);
        session.GetProperty("tenant").GetProperty("tenancyName").GetString().ShouldBe(IntegrationTestHost.OtherTenancyName);
    }

    [Fact]
    public async Task sign_in_happens_in_the_tenant_the_header_names()
    {
        // Both tenants have a user called admin: the header decides which one signs in.
        var token = await _host.SignInAsync(_host.OtherTenantId, "admin", TestSecrets.AdminPassword);

        using var client = _host.CreateClient(accessToken: token);
        var session = await GetSessionAsync(client);
        session.GetProperty("tenant").GetProperty("tenancyName").GetString().ShouldBe(IntegrationTestHost.OtherTenancyName);
    }

    [Fact]
    public async Task a_signed_in_user_cannot_switch_tenant_with_the_header()
    {
        var token = await _host.SignInAsync(_host.DefaultTenantId, "admin", TestSecrets.AdminPassword);

        // The token is for the Default tenant; the header asks for the other tenant.
        using var client = _host.CreateClient(_host.OtherTenantId, token);
        var session = await GetSessionAsync(client);
        session.GetProperty("tenant").GetProperty("tenancyName").GetString().ShouldBe(
            IntegrationTestHost.DefaultTenancyName,
            "the tenant header moved a signed-in user into another tenant");
    }

    private static async Task<JsonElement> GetSessionAsync(HttpClient client)
    {
        var body = await client.GetStringAsync(SessionPath);
        return IntegrationTestHost.Result(body);
    }
}
