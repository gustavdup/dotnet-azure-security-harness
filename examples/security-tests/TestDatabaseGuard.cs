// ------------------------------------------------------------------------------------------------
// EXAMPLE TEST HELPER TestDatabaseGuard (destination guard). Not compiled or run in this repo (see
// README.md in this folder). DestinationGuardTests.cs tests it.
//
// Tests write and delete data. The guard makes a test host refuse to start against any database
// that is not clearly a test database: anything in Production, any Azure SQL server, any server that
// is not on this machine or in the list of test hosts, and any database whose name does not say test.
// Call it where your test host builds its DbContext options, and in your test base class.
// ------------------------------------------------------------------------------------------------

using Microsoft.EntityFrameworkCore;
using System;
using System.Data.Common;
using System.Linq;

namespace HarnessSample.SecurityTests;

public static class TestDatabaseGuard
{
    /// <summary>
    /// Extra test database hosts (comma separated), for example the SQL Server service container of
    /// a CI job. Hosts on this machine are always allowed.
    /// </summary>
    public const string TestHostsVariable = "TEST_DATABASE_HOSTS";

    private static readonly string[] LocalHosts = { "localhost", "127.0.0.1", "::1", ".", "(local)" };

    /// <summary>Throws unless the context points at an in-memory or local test database.</summary>
    public static void EnsureTestDatabase(DbContext context)
    {
        var provider = context.Database.ProviderName ?? string.Empty;
        var connectionString = context.Database.IsRelational() ? context.Database.GetConnectionString() : null;
        EnsureTestDatabase(provider, connectionString);
    }

    /// <summary>Throws unless the provider and connection string name an in-memory or local test database.</summary>
    public static void EnsureTestDatabase(string provider, string connectionString)
    {
        var environment = Environment.GetEnvironmentVariable("ASPNETCORE_ENVIRONMENT")
                          ?? Environment.GetEnvironmentVariable("DOTNET_ENVIRONMENT");
        if (string.Equals(environment, "Production", StringComparison.OrdinalIgnoreCase))
        {
            Refuse("the environment is Production");
        }

        if (provider.EndsWith(".InMemory", StringComparison.Ordinal))
        {
            return;
        }

        var builder = new DbConnectionStringBuilder { ConnectionString = connectionString ?? string.Empty };
        if (provider.EndsWith(".Sqlite", StringComparison.Ordinal))
        {
            var source = Value(builder, "Data Source", "DataSource", "Filename");
            var mode = Value(builder, "Mode");
            if (source == ":memory:" || string.Equals(mode, "Memory", StringComparison.OrdinalIgnoreCase))
            {
                return;
            }

            Refuse("a SQLite database on disk; use an in-memory one");
        }

        var server = Value(builder, "Server", "Data Source", "Address", "Addr", "Network Address");
        var database = Value(builder, "Database", "Initial Catalog");
        if (string.IsNullOrWhiteSpace(server) || string.IsNullOrWhiteSpace(database))
        {
            Refuse($"cannot tell the server and database from the connection string (provider {provider})");
        }

        var host = HostOf(server);
        if (host.EndsWith(".database.windows.net", StringComparison.OrdinalIgnoreCase))
        {
            Refuse($"{host} is an Azure SQL server");
        }

        var testHosts = (Environment.GetEnvironmentVariable(TestHostsVariable) ?? string.Empty)
            .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        var isLocal = LocalHosts.Contains(host, StringComparer.OrdinalIgnoreCase)
                      || host.StartsWith("(localdb)", StringComparison.OrdinalIgnoreCase)
                      || testHosts.Contains(host, StringComparer.OrdinalIgnoreCase);
        if (!isLocal)
        {
            Refuse($"{host} is not this machine or a test database host ({TestHostsVariable})");
        }

        if (database.IndexOf("test", StringComparison.OrdinalIgnoreCase) < 0)
        {
            Refuse($"the database {database} does not have \"test\" in its name");
        }
    }

    private static string HostOf(string server)
    {
        var host = server.Trim();
        var colon = host.IndexOf(':');
        if (colon >= 0 && host[..colon].Length <= 5)
        {
            host = host[(colon + 1)..];          // tcp:name or np:name
        }

        if (host.StartsWith("(localdb)", StringComparison.OrdinalIgnoreCase))
        {
            return host;
        }

        return host.Split(',', '\\')[0].Trim(); // name,port or name\instance
    }

    private static string Value(DbConnectionStringBuilder builder, params string[] keys)
    {
        foreach (var key in keys)
        {
            if (builder.TryGetValue(key, out var value) && value is string text && text.Length > 0)
            {
                return text;
            }
        }

        return null;
    }

    private static void Refuse(string why)
    {
        throw new InvalidOperationException(
            "Tests refuse this database: " + why + ". Tests only run against an in-memory database or a " +
            "local database whose name contains \"test\" (add a CI container host to " + TestHostsVariable + ").");
    }
}
