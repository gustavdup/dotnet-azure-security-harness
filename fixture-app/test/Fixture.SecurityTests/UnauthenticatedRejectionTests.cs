using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using System.Net;
using Xunit;

namespace Fixture.SecurityTests;

/// <summary>
/// The fixture's version of example UnauthenticatedRejectionTests (examples/security-tests/): every endpoint rejects a
/// caller without a login, unless it is on Security/anonymous-allowlist.txt with a reason.
/// It finds endpoints from the app's own route table, so a new endpoint is covered without work.
/// </summary>
public class UnauthenticatedRejectionTests : IClassFixture<WebApplicationFactory<Program>>
{
    private readonly WebApplicationFactory<Program> _factory;

    public UnauthenticatedRejectionTests(WebApplicationFactory<Program> factory) => _factory = factory;

    private static Dictionary<string, string> Allowlist() =>
        File.ReadAllLines(Path.Combine(AppContext.BaseDirectory, "Security", "anonymous-allowlist.txt"))
            .Select(l => l.Trim())
            .Where(l => l.Length > 0 && !l.StartsWith('#'))
            .Select(l => l.Split(" # ", 2))
            .ToDictionary(p => p[0].Trim(), p => p.Length > 1 ? p[1].Trim() : "");

    private List<RouteEndpoint> Endpoints() =>
        _factory.Services.GetRequiredService<EndpointDataSource>().Endpoints.OfType<RouteEndpoint>().ToList();

    private static string Name(RouteEndpoint e) => e.Metadata.GetMetadata<IEndpointNameMetadata>()?.EndpointName ?? e.RoutePattern.RawText ?? "";

    [Fact]
    public async Task every_endpoint_not_on_the_allowlist_answers_401_without_a_login()
    {
        var allow = Allowlist();
        var client = _factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });
        var open = new List<string>();
        foreach (var e in Endpoints().Where(e => !allow.ContainsKey(Name(e))))
        {
            var method = e.Metadata.GetMetadata<HttpMethodMetadata>()?.HttpMethods.FirstOrDefault() ?? "GET";
            var path = "/" + (e.RoutePattern.RawText ?? "").TrimStart('/');
            var response = await client.SendAsync(new HttpRequestMessage(new HttpMethod(method), path));
            if (response.StatusCode != HttpStatusCode.Unauthorized)
                open.Add($"{method} {path} ({Name(e)}): {(int)response.StatusCode}");
        }
        Assert.True(open.Count == 0,
            "These endpoints answer without a login. Add .RequireAuthorization() (or [Authorize]), " +
            "or add the endpoint name to Security/anonymous-allowlist.txt with a reason and an active PR-05 suppression: " + string.Join("; ", open));
    }

    [Fact]
    public void every_allowlist_entry_names_an_endpoint_and_gives_a_reason()
    {
        var names = Endpoints().Select(Name).ToHashSet();
        var stale = Allowlist().Where(a => !names.Contains(a.Key) || a.Value.Length == 0).Select(a => a.Key).ToList();
        Assert.True(stale.Count == 0,
            "Remove these allowlist entries or add the reason after \" # \": " + string.Join(", ", stale));
    }
}
