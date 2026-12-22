// The fixture's part of the harness startup smoke test (from harness/templates/tests/StartupSmokeTests/SmokeSetup.cs).
// Fixture.Web needs no configuration and no database to start.
namespace HarnessSmoke;

public sealed class SmokeHost : HarnessSmokeHost<Program>
{
}
