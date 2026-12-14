using System;
using System.Security.Cryptography;

namespace HarnessSample.Configuration;

/// <summary>
/// Per-process random values used only when a secret is not supplied outside Production
/// (local development and tests). They are never written anywhere and change on every start.
/// Production refuses to start without the real values from Key Vault.
/// </summary>
public static class EphemeralSecrets
{
    private static readonly Lazy<string> _passPhrase = new(() => NewValue(24));
    private static readonly Lazy<string> _jwtSigningKey = new(() => NewValue(48));

    public static string PassPhrase => _passPhrase.Value;

    public static string JwtSigningKey => _jwtSigningKey.Value;

    public static string NewValue(int byteCount)
    {
        return Convert.ToBase64String(RandomNumberGenerator.GetBytes(byteCount));
    }
}
