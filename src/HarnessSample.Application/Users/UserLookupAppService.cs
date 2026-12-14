using Abp.Application.Services.Dto;
using Abp.Domain.Repositories;
using HarnessSample.Authorization.Users;
using Microsoft.EntityFrameworkCore;
using System.Linq;
using System.Threading.Tasks;

namespace HarnessSample.Users;

/// <summary>
/// User lookup for the "assign to" picker.
/// </summary>
// HARNESS-PLANT P06: no [AbpAuthorize] on the class or the method, so the dynamic API serves
// every user's name and e-mail address to anonymous callers.
public class UserLookupAppService : HarnessSampleAppServiceBase
{
    private readonly IRepository<User, long> _userRepository;

    public UserLookupAppService(IRepository<User, long> userRepository)
    {
        _userRepository = userRepository;
    }

    public async Task<ListResultDto<NameValueDto>> GetUserEmailsAsync()
    {
        var users = await _userRepository.GetAll()
            .OrderBy(u => u.UserName)
            .Select(u => new NameValueDto(u.UserName, u.EmailAddress))
            .ToListAsync();

        return new ListResultDto<NameValueDto>(users);
    }
}
