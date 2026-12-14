using HarnessSample.Configuration;
using System;

namespace HarnessSample.Authorization.Users;

/// <summary>
/// Initial password for seeded and newly created admin users.
/// There is no built-in default: the value comes from the App__AdminSeedPassword environment
/// variable (an App Service setting that references Key Vault). When it is not supplied, a random
/// password nobody knows is used, so the admin must set a new one through password reset.
/// </summary>
public static class AdminSeedPassword
{
    public const string EnvironmentVariable = "App__AdminSeedPassword";

    private static readonly Lazy<string> _generated = new(() => EphemeralSecrets.NewValue(24) + "aA1!");

    public static string Get()
    {
        var supplied = Environment.GetEnvironmentVariable(EnvironmentVariable);
        return string.IsNullOrWhiteSpace(supplied) ? _generated.Value : supplied;
    }
}
