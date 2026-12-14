using Abp.Dependency;
using Abp.EntityFrameworkCore;
using HarnessSample.Users;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;
using System;
using System.Threading.Tasks;

namespace HarnessSample.EntityFrameworkCore.Repositories;

public class UserReportRepository : IUserReportRepository, ITransientDependency
{
    private readonly IDbContextProvider<HarnessSampleDbContext> _dbContextProvider;

    public UserReportRepository(IDbContextProvider<HarnessSampleDbContext> dbContextProvider)
    {
        _dbContextProvider = dbContextProvider;
    }

    public async Task<int> CountUsersWithSurnameAsync(string surname)
    {
        var context = await _dbContextProvider.GetDbContextAsync();
        await context.Database.OpenConnectionAsync();

        using var command = context.Database.GetDbConnection().CreateCommand();
        command.Transaction = context.Database.CurrentTransaction?.GetDbTransaction();

        // HARNESS-PLANT P08: user input concatenated straight into the SQL text (SQL injection).
        command.CommandText = "SELECT COUNT(*) FROM AbpUsers WHERE IsDeleted = 0 AND Surname = '" + surname + "'";

        return Convert.ToInt32(await command.ExecuteScalarAsync());
    }
}
