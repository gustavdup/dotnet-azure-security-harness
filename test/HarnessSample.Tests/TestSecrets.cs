using HarnessSample.Authorization.Users;
using HarnessSample.Configuration;
using System;

namespace HarnessSample.Tests;

/// <summary>
/// Secrets for test hosts, generated per test run and passed through the same environment
/// variables that App Service uses in Azure. Nothing here is committed or reused.
/// </summary>
public static class TestSecrets
{
    public const string JwtSecurityKeyEnvironmentVariable = "Authentication__JwtBearer__SecurityKey";

    public static readonly string AdminPassword = GetOrSet(AdminSeedPassword.EnvironmentVariable, () => "Test-" + EphemeralSecrets.NewValue(12) + "aA1!");

    public static readonly string PassPhrase = GetOrSet(HarnessSampleConsts.PassPhraseEnvironmentVariable, () => EphemeralSecrets.NewValue(24));

    public static readonly string JwtSecurityKey = GetOrSet(JwtSecurityKeyEnvironmentVariable, () => EphemeralSecrets.NewValue(48));

    // An explicit static constructor removes beforefieldinit, so calling EnsureInitialised is
    // guaranteed to run the field initialisers above.
    static TestSecrets()
    {
    }

    /// <summary>Forces the static fields above to be set before any host or seeder reads them.</summary>
    public static void EnsureInitialised()
    {
    }

    private static string GetOrSet(string name, Func<string> create)
    {
        var existing = Environment.GetEnvironmentVariable(name);
        if (!string.IsNullOrWhiteSpace(existing))
        {
            return existing;
        }

        var value = create();
        Environment.SetEnvironmentVariable(name, value);
        return value;
    }
}
