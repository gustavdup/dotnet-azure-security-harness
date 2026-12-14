using Abp.Authorization;
using HarnessSample.Authorization;
using System.Threading.Tasks;

namespace HarnessSample.Users;

[AbpAuthorize(PermissionNames.Pages_Users)]
public class UserReportAppService : HarnessSampleAppServiceBase
{
    private readonly IUserReportRepository _userReportRepository;

    public UserReportAppService(IUserReportRepository userReportRepository)
    {
        _userReportRepository = userReportRepository;
    }

    /// <summary>Counts users with the given surname. The surname comes straight from the request.</summary>
    public Task<int> CountBySurnameAsync(string surname)
    {
        return _userReportRepository.CountUsersWithSurnameAsync(surname);
    }
}
