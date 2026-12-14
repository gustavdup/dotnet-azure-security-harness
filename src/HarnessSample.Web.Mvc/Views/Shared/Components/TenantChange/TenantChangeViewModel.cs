using Abp.AutoMapper;
using HarnessSample.Sessions.Dto;

namespace HarnessSample.Web.Views.Shared.Components.TenantChange;

[AutoMapFrom(typeof(GetCurrentLoginInformationsOutput))]
public class TenantChangeViewModel
{
    public TenantLoginInfoDto Tenant { get; set; }
}
