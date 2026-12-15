using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using System.Net;
using Xunit;

namespace Fixture.SecurityTests;

/// <summary>
/// The fixture's version of example ProductionExposureTests (examples/security-tests/): run as Production, an error
/// shows no stack trace and the app sends HSTS.
/// </summary>
public class ProductionExposureTests : IClassFixture<ProductionExposureTests.ProductionFactory>
{
    public sealed class ProductionFactory : WebApplicationFactory<Program>
    {
        protected override void ConfigureWebHost(IWebHostBuilder builder) => builder.UseEnvironment("Production");
    }

    private readonly ProductionFactory _factory;

    public ProductionExposureTests(ProductionFactory factory) => _factory = factory;

    [Fact]
    public async Task an_unknown_path_in_production_answers_404_with_an_empty_body()
    {
        var client = _factory.CreateClient(new WebApplicationFactoryClientOptions { BaseAddress = new Uri("https://example.test") });
        var response = await client.GetAsync("/no-such-page");
        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
        Assert.True((await response.Content.ReadAsStringAsync()).Length == 0,
            "Production must not render framework or developer pages for unknown paths.");
    }

    [Fact]
    public async Task production_sends_strict_transport_security()
    {
        var client = _factory.CreateClient(new WebApplicationFactoryClientOptions { BaseAddress = new Uri("https://example.test") });
        var response = await client.GetAsync("/health");
        Assert.True(response.Headers.Contains("Strict-Transport-Security"),
            "Production must call app.UseHsts() so browsers keep to HTTPS.");
    }
}
