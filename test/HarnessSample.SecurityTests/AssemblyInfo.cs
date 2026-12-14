using Xunit;

// The ABP integration test bases share some process-wide state, so run these tests one at a time.
[assembly: CollectionBehavior(DisableTestParallelization = true)]
