using Abp.Application.Services;
using HarnessSample.MultiTenancy.Dto;

namespace HarnessSample.MultiTenancy;

public interface ITenantAppService : IAsyncCrudAppService<TenantDto, int, PagedTenantResultRequestDto, CreateTenantDto, TenantDto>
{
}

