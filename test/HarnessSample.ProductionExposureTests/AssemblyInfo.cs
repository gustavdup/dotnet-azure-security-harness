using Xunit;

// One Production host per test process; tests share it through a class fixture.
[assembly: CollectionBehavior(DisableTestParallelization = true)]
