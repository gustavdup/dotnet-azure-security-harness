// ------------------------------------------------------------------------------------------------
// EXAMPLE INTEGRATION TEST SignInTests (critical path: sign-in). Not compiled or run in this repo
// (see README.md in this folder).
//
// What it proves: a user signs in through the real token endpoint and the token works; a wrong
// password gets no token; an API that needs a login refuses a request without one.
//
// The trait marks the test for the harness coverage check: with `critical_paths` naming `sign-in`
// in .harness/app.yml, code matching that path and no test carrying
// [Trait("Harness", "critical:sign-in")] is reported as a missing test.
// ------------------------------------------------------------------------------------------------

using HarnessSample.Tests;
using Shouldly;
using System;
using System.Net;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using Xunit;

namespace HarnessSample.IntegrationTests;

[Collection(IntegrationHostCollection.Name)]
[Trait("Harness", "critical:sign-in")]
public class SignInTests
{
    private readonly IntegrationTestHost _host;

    public SignInTests(IntegrationTestHost host)
    {
        _host = host;
    }

    [Fact]
    public async Task tenant_admin_signs_in_and_the_token_identifies_the_user()
    {
        var token = await _host.SignInAsync(_host.DefaultTenantId, "admin", TestSecrets.AdminPassword);
        token.ShouldNotBeNullOrWhiteSpace("the token endpoint answered without an access token");

        using var client = _host.CreateClient(accessToken: token);
        var body = await client.GetStringAsync("/api/services/app/Session/GetCurrentLoginInformations");
        var session = IntegrationTestHost.Result(body);
        var user = session.GetProperty("user");
        user.ValueKind.ShouldBe(JsonValueKind.Object, "the access token did not sign the request in");
        user.GetProperty("userName").GetString().ShouldBe("admin");

        // The host has an admin too: without this check a tenant header the app ignores would
        // sign in the host admin and the test would still pass.
        var tenant = session.GetProperty("tenant");
        tenant.ValueKind.ShouldBe(JsonValueKind.Object, "the admin signed in to the host, not to the tenant");
        tenant.GetProperty("tenancyName").GetString().ShouldBe(IntegrationTestHost.DefaultTenancyName);
    }

    [Fact]
    public async Task a_wrong_password_gets_no_token()
    {
        using var response = await _host.PostSignInAsync(_host.DefaultTenantId, "admin", IntegrationTestHost.NewPassword());
        var body = await response.Content.ReadAsStringAsync();

        response.IsSuccessStatusCode.ShouldBeFalse("sign-in with a wrong password answered " + (int)response.StatusCode);
        using var answer = JsonDocument.Parse(body);
        answer.RootElement.GetProperty("success").GetBoolean().ShouldBeFalse();
        answer.RootElement.GetProperty("result").ValueKind.ShouldBe(JsonValueKind.Null, "sign-in with a wrong password returned a result");
    }

    [Fact]
    public async Task a_protected_api_refuses_a_request_without_a_token()
    {
        using var client = _host.CreateClient(_host.DefaultTenantId);
        using var response = await client.GetAsync("/api/services/app/User/GetAll");
        response.StatusCode.ShouldBe(HttpStatusCode.Unauthorized, "a protected API answered without a login");
    }

    [Fact]
    public async Task a_forged_token_is_refused()
    {
        // A well-formed token for the admin user, signed with a key the app does not have.
        var forged = Base64Url("{\"alg\":\"HS256\",\"typ\":\"JWT\"}") + "." +
                     Base64Url("{\"sub\":\"2\",\"name\":\"admin\"}") + "." +
                     Base64Url(Guid.NewGuid().ToString("N"));
        using var client = _host.CreateClient(_host.DefaultTenantId, forged);
        using var response = await client.GetAsync("/api/services/app/User/GetAll");
        response.StatusCode.ShouldBe(HttpStatusCode.Unauthorized, "a token the app did not sign was accepted");
    }

    private static string Base64Url(string text) =>
        Convert.ToBase64String(Encoding.UTF8.GetBytes(text)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
}
