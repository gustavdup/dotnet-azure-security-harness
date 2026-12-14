using HarnessSample.Configuration;
using Microsoft.Extensions.Configuration;

namespace HarnessSample.Authentication.JwtBearer
{
    /// <summary>
    /// Resolves the JWT signing key. The key is never committed: appsettings files hold an empty
    /// value and the real key comes from Key Vault through the Authentication__JwtBearer__SecurityKey
    /// environment variable. Outside Production an empty key falls back to a per-process random key;
    /// HarnessSampleWebCoreModule refuses to start in Production without a configured key.
    /// </summary>
    public static class JwtSigningKey
    {
        public const string ConfigurationKey = "Authentication:JwtBearer:SecurityKey";

        public static bool IsConfigured(IConfiguration configuration)
        {
            return !string.IsNullOrWhiteSpace(configuration[ConfigurationKey]);
        }

        public static string Resolve(IConfiguration configuration)
        {
            var configured = configuration[ConfigurationKey];
            return string.IsNullOrWhiteSpace(configured) ? EphemeralSecrets.JwtSigningKey : configured;
        }
    }
}
