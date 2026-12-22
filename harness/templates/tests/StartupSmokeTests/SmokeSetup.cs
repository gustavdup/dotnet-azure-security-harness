// Your part of the harness startup smoke test (PR-10 and EST-10). Copied once from
// harness/templates/tests/StartupSmokeTests/SmokeSetup.cs; this file is yours to edit.
// HarnessStartupSmoke.cs next to it is the harness's and must stay as shipped.
using Microsoft.Extensions.DependencyInjection;

namespace HarnessSmoke;

/// <summary>Names the host to start: change Program to your web host's entry point class
/// (the class with Main, or the top-level Program of minimal hosting). The class must be visible
/// to this project: add `public partial class Program;` at the end of a minimal-hosting Program.cs.</summary>
public sealed class SmokeHost : HarnessSmokeHost<Program>
{
    /// <summary>Plain test values the app needs to start, added last to its configuration.
    /// Never a real secret or a production address: use dummy values (a random key made here is fine).</summary>
    protected override IDictionary<string, string?> TestConfiguration() => new Dictionary<string, string?>
    {
        // ["App:ServerRootAddress"] = "https://localhost/",
    };

    /// <summary>Swap what needs the network. Database says what app.yml asked for:
    /// "sqlite-inmemory" (replace the DbContext registration with SQLite in memory),
    /// "sql-container" (the job's SQL Server container; read its address from the job's env) or "none".</summary>
    protected override void ConfigureTestServices(IServiceCollection services)
    {
        // if (Database == "sqlite-inmemory") { ... replace DbContextOptions<YourDbContext> ... }
    }
}
