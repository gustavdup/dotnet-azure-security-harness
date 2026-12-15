namespace Fixture.Web;

/// <summary>Lane 3 test only: insecure randomness (CA5394), a warned PR-01-CA finding.</summary>
public static class OrderCodes
{
    public static int Next() => new Random().Next(1000, 9999);
}
