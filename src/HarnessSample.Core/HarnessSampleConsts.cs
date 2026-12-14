using System;

namespace HarnessSample;

public class HarnessSampleConsts
{
    public const string LocalizationSourceName = "HarnessSample";

    public const string ConnectionStringName = "Default";

    public const bool MultiTenancyEnabled = true;

    /// <summary>
    /// Name of the environment variable that supplies the SimpleStringCipher pass phrase.
    /// In Azure it is an App Service setting that references a Key Vault secret.
    /// </summary>
    public const string PassPhraseEnvironmentVariable = "HARNESSSAMPLE_PASSPHRASE";

    /// <summary>
    /// Pass phrase for SimpleStringCipher decrypt/encrypt operations.
    /// Never committed: it comes from Key Vault through the environment. Empty when not supplied;
    /// HarnessSampleCoreModule then uses a per-process random value outside Production, and
    /// HarnessSampleWebCoreModule refuses to start in Production.
    /// </summary>
    // HARNESS-PLANT P02: the startup template's public default pass phrase, hard-coded.
    public static readonly string DefaultPassPhrase = "gsKxGZ012HLL3MI5";
}
