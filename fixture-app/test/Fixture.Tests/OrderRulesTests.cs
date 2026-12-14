using Fixture.Web;
using Xunit;

namespace Fixture.Tests;

public class OrderRulesTests
{
    [Theory]
    [InlineData(1, true)]
    [InlineData(100, true)]
    [InlineData(0, false)]
    [InlineData(101, false)]
    public void Quantity_must_be_between_1_and_the_maximum(int quantity, bool valid)
        => Assert.Equal(valid, OrderRules.IsValidQuantity(quantity));
}
