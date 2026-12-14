using Abp.Application.Services;
using HarnessSample.Authorization.Accounts.Dto;
using System.Threading.Tasks;

namespace HarnessSample.Authorization.Accounts;

public interface IAccountAppService : IApplicationService
{
    Task<IsTenantAvailableOutput> IsTenantAvailable(IsTenantAvailableInput input);

    Task<RegisterOutput> Register(RegisterInput input);
}
