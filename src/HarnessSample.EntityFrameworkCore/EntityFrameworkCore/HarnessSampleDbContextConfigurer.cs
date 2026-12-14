using Microsoft.EntityFrameworkCore;
using System.Data.Common;

namespace HarnessSample.EntityFrameworkCore;

public static class HarnessSampleDbContextConfigurer
{
    public static void Configure(DbContextOptionsBuilder<HarnessSampleDbContext> builder, string connectionString)
    {
        builder.UseSqlServer(connectionString);
    }

    public static void Configure(DbContextOptionsBuilder<HarnessSampleDbContext> builder, DbConnection connection)
    {
        builder.UseSqlServer(connection);
    }
}
