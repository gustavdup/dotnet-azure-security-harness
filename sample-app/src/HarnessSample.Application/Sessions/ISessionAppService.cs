using Abp.Application.Services;
using HarnessSample.Sessions.Dto;
using System.Threading.Tasks;

namespace HarnessSample.Sessions;

public interface ISessionAppService : IApplicationService
{
    Task<GetCurrentLoginInformationsOutput> GetCurrentLoginInformations();
}
