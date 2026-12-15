using System.Text.Json;
using Xunit;

namespace Fixture.SecurityTests;

/// <summary>
/// The fixture's version of example ConfigGuardTests (examples/security-tests/): no committed appsettings file
/// holds a secret-shaped value.
/// </summary>
public class ConfigGuardTests
{
    private static readonly string[] SecretKeys = { "password", "secret", "securitykey", "connectionstring", "apikey" };

    private static string RepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir != null && !File.Exists(Path.Combine(dir.FullName, "global.json")))
            dir = dir.Parent;
        return dir?.FullName ?? throw new InvalidOperationException("global.json not found above the test output");
    }

    [Fact]
    public void no_committed_appsettings_holds_a_secret_value()
    {
        var files = Directory.EnumerateFiles(Path.Combine(RepoRoot(), "src"), "appsettings*.json", SearchOption.AllDirectories)
            .Where(f => !f.Contains($"{Path.DirectorySeparatorChar}bin{Path.DirectorySeparatorChar}") &&
                        !f.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}"))
            .ToList();
        Assert.NotEmpty(files);
        var offenders = new List<string>();
        foreach (var file in files)
        {
            using var doc = JsonDocument.Parse(File.ReadAllText(file),
                new JsonDocumentOptions { CommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true });
            Walk(doc.RootElement, Path.GetFileName(file), offenders);
        }
        Assert.True(offenders.Count == 0,
            "Move these values to user secrets or the app's key vault and leave them empty in the file: " + string.Join(", ", offenders));
    }

    private static void Walk(JsonElement e, string path, List<string> offenders)
    {
        if (e.ValueKind != JsonValueKind.Object) return;
        foreach (var p in e.EnumerateObject())
        {
            var here = $"{path}:{p.Name}";
            if (p.Value.ValueKind == JsonValueKind.String && p.Value.GetString()!.Length > 0 &&
                SecretKeys.Any(k => p.Name.Contains(k, StringComparison.OrdinalIgnoreCase)))
                offenders.Add(here);
            Walk(p.Value, here, offenders);
        }
    }
}
