// ------------------------------------------------------------------------------------------------
// EXAMPLE SECURITY TEST ProductionExposureTests (nothing exposed in production). Not compiled or run in this repo (see README.md in this folder).
//
// What it proves: run as Production, the web host does not expose developer-only surfaces (Swagger,
// the job dashboard); a sanity request proves the host is up, so a 404 means "not mapped".
//
// It was written for the sample ASP.NET Boilerplate app the harness was first tested on, so its
// namespaces, base classes and assemblies are that app's. Use it as a model: write your own test
// against your app, do not copy it unchanged.
//
// How the harness finds it (check PR-06-SEC): any test project in the solution named in
// .harness/app.yml whose .csproj name matches `security_test_projects` (default `*.SecurityTests`,
// `*.ProductionExposureTests`); `test_globs` limits where test projects are looked for.
// Result rules: a failed test fails PR-06-SEC; a skipped or not-run test is a FAIL; a crash or a
// build error of the test project is ERROR/INFRA (never a pass); no matching project is a FAIL
// (no_security_tests_found).
// ------------------------------------------------------------------------------------------------

using Shouldly;
using System.Net;
using System.Threading.Tasks;
using Xunit;

namespace HarnessSample.ProductionExposureTests;

/// <summary>
/// with ASPNETCORE_ENVIRONMENT=Production, the Web.Host does not expose Swagger or Hangfire.
/// The real Startup pipeline runs; a sanity check proves the host is up, so a 404 means "not mapped".
/// </summary>
public class ProductionExposureTests : IClassFixture<ProductionWebHostFixture>
{
    private readonly ProductionWebHostFixture _fixture;

    public ProductionExposureTests(ProductionWebHostFixture fixture)
    {
        _fixture = fixture;
    }

    [Fact]
    public async Task production_host_is_up()
    {
        // An anonymous ABP endpoint that reads settings and localisation from the database.
        var response = await _fixture.Client.GetAsync("/AbpUserConfiguration/GetAll");
        response.StatusCode.ShouldBe(HttpStatusCode.OK);
    }

    [Theory]
    [InlineData("/swagger/v1/swagger.json")]
    [InlineData("/swagger/index.html")]
    [InlineData("/swagger")]
    public async Task swagger_is_not_mapped_in_production(string path)
    {
        var response = await _fixture.Client.GetAsync(path);
        response.StatusCode.ShouldBe(HttpStatusCode.NotFound, $"{path} answered in Production");
    }

    [Theory]
    [InlineData("/hangfire")]
    [InlineData("/hangfire/stats")]
    public async Task hangfire_dashboard_is_not_mapped_in_production(string path)
    {
        var response = await _fixture.Client.GetAsync(path);
        response.StatusCode.ShouldBe(HttpStatusCode.NotFound, $"{path} answered in Production");
    }
}
