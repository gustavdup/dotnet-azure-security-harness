namespace Fixture.Web;

/// <summary>Lane 3 test only (draft 1): raw SQL built from strings, a PR-02-HX finding.</summary>
public static class DrillSearch
{
    public static object Find(dynamic db, string name) => db.Users.FromSqlRaw("SELECT * FROM Users WHERE Name = '" + name + "'");
}
