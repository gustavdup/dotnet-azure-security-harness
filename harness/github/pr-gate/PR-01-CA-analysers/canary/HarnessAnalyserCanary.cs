// Harness analyser canary (PR-01-CA). The harness props file compiles this file into every C#
// project of the build. MD5 is CA5351, a security rule that is a warning only when the security
// analysers run in AnalysisModeSecurity All, so a missing canary warning for a project means its
// analysers did not run as the gate needs (ERROR analysers_did_not_run), never "no findings".
// The type is internal and unused; it adds nothing callable to the app.
namespace HarnessAnalyserCanary
{
    internal static class HarnessAnalyserCanaryProbe
    {
        internal static byte[] Probe(byte[] data)
        {
            using (var h = System.Security.Cryptography.MD5.Create())
            {
                return h.ComputeHash(data);
            }
        }
    }
}
