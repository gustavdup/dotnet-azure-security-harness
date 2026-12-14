using HarnessSample.Roles.Dto;
using System.Collections.Generic;

namespace HarnessSample.Web.Models.Users;

public class UserListViewModel
{
    public IReadOnlyList<RoleDto> Roles { get; set; }
}
