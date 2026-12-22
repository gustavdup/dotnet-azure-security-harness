// ------------------------------------------------------------------------------------------------
// EXAMPLE SECURITY TEST DestinationGuardTests (destination guard). Not compiled or run in this repo
// (see README.md in this folder).
//
// What it proves: the tests run against a test database, and the guard in TestDatabaseGuard.cs
// refuses every database that is not one: the app's own committed connection string, Azure SQL,
// a server elsewhere on the network, a database without "test" in its name, anything in Production.
// So a wrong environment variable or a copied connection string cannot point a test run at real data.
//
// It was written for the sample ASP.NET Boilerplate app the harness was first tested on, so its
// namespaces, base classes and assemblies are that app's. Use it as a model, do not copy it unchanged.
//
// How the harness finds it (check PR-06-SEC): any test project in the solution named in
// .harness/app.yml whose .csproj name matches `security_test_projects` (default `*.SecurityTests`,
// `*.ProductionExposureTests`). A failed, skipped or not-run test fails PR-06-SEC.
// ------------------------------------------------------------------------------------------------

using HarnessSample.Tests;
using Microsoft.Extensions.Configuration;
using Shouldly;
using System;
using System.IO;
using Xunit;

namespace HarnessSample.SecurityTests;

/// <summary>Tests refuse any database that is not a test database.</summary>
[Trait("Harness", "critical:test-database")]
public class DestinationGuardTests : HarnessSampleTestBase
{
    private const string SqlServer = "Microsoft.EntityFrameworkCore.SqlServer";

    [Fact]
    public void the_tests_use_a_test_database()
    {
        UsingDbContext(context => TestDatabaseGuard.EnsureTestDatabase(context));
    }

    [Fact]
    public void the_apps_committed_connection_string_is_refused()
    {
        var appSettings = new ConfigurationBuilder()
            .SetBasePath(Path.Combine(SecurityTestSetup.RepoRoot, "src", "HarnessSample.Web.Host"))
            .AddJsonFile("appsettings.json", optional: false)
            .Build();
        var connectionString = appSettings.GetConnectionString("Default");
        connectionString.ShouldNotBeNullOrWhiteSpace();

        Should.Throw<InvalidOperationException>(() => TestDatabaseGuard.EnsureTestDatabase(SqlServer, connectionString),
            "the guard accepts the app's own database: a test run with a missing override would write to it");
    }

    [Theory]
    [InlineData("Server=tcp:app-prod.database.windows.net,1433;Database=HarnessSample_Test;Authentication=Active Directory Default;")]
    [InlineData("Server=sql01.internal.example.com;Database=HarnessSample_Test;Trusted_Connection=True;")]
    [InlineData("Server=localhost;Database=HarnessSampleDb;Trusted_Connection=True;")]
    [InlineData("Data Source=localhost,1433;Initial Catalog=Reporting;Integrated Security=True;")]
    [InlineData("Database=HarnessSample_Test;")]
    public void the_guard_refuses_a_database_that_is_not_for_tests(string connectionString)
    {
        Should.Throw<InvalidOperationException>(() => TestDatabaseGuard.EnsureTestDatabase(SqlServer, connectionString));
    }

    [Theory]
    [InlineData("Server=localhost,1433;Database=HarnessSample_Test;Trusted_Connection=True;")]
    [InlineData("Server=(localdb)\\MSSQLLocalDB;Database=HarnessSampleTests;Trusted_Connection=True;")]
    public void the_guard_allows_a_local_test_database(string connectionString)
    {
        Should.NotThrow(() => TestDatabaseGuard.EnsureTestDatabase(SqlServer, connectionString));
    }

    [Fact]
    public void the_guard_refuses_everything_in_production()
    {
        var before = Environment.GetEnvironmentVariable("ASPNETCORE_ENVIRONMENT");
        try
        {
            Environment.SetEnvironmentVariable("ASPNETCORE_ENVIRONMENT", "Production");
            Should.Throw<InvalidOperationException>(
                () => TestDatabaseGuard.EnsureTestDatabase("Microsoft.EntityFrameworkCore.InMemory", null));
        }
        finally
        {
            Environment.SetEnvironmentVariable("ASPNETCORE_ENVIRONMENT", before);
        }
    }
}
