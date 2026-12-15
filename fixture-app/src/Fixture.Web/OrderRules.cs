namespace Fixture.Web;

/// <summary>A little business logic for the unit test project (PR-06).</summary>
public static class OrderRules
{
    public const int MaxQuantity = 100;

    public static bool IsValidQuantity(int quantity) => quantity is > 0 and <= MaxQuantity;
}
// lane 3: second push supersedes the first
