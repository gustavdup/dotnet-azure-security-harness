using HarnessSample.Tests;
using System;
using System.IO;
using System.Runtime.CompilerServices;

namespace HarnessSample.ProductionExposureTests;

internal static class SecurityTestSetup
{
    /// <summary>
    /// Runs before any test code, so the pass phrase, signing key and admin seed password are in the
    /// environment before HarnessSampleConsts or AppConfigurations read them.
    /// </summary>
    [ModuleInitializer]
    internal static void Initialise()
    {
        TestSecrets.EnsureInitialised();
    }

    /// <summary>The repository root: the folder that holds HarnessSample.sln.</summary>
    public static string RepoRoot
    {
        get
        {
            var dir = new DirectoryInfo(AppContext.BaseDirectory);
            while (dir != null && !File.Exists(Path.Combine(dir.FullName, "HarnessSample.sln")))
            {
                dir = dir.Parent;
            }

            return dir?.FullName ?? throw new InvalidOperationException("Could not find HarnessSample.sln above " + AppContext.BaseDirectory);
        }
    }
}
