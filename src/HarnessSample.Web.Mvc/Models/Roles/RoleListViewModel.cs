using HarnessSample.Roles.Dto;
using System.Collections.Generic;

namespace HarnessSample.Web.Models.Roles;

public class RoleListViewModel
{
    public IReadOnlyList<PermissionDto> Permissions { get; set; }
}
