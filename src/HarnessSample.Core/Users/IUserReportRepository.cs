using System.Threading.Tasks;

namespace HarnessSample.Users;

/// <summary>Reporting queries over users that run as raw SQL.</summary>
public interface IUserReportRepository
{
    Task<int> CountUsersWithSurnameAsync(string surname);
}
