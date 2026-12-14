using Abp.Authorization;
using HarnessSample.Authorization.Roles;
using HarnessSample.Authorization.Users;

namespace HarnessSample.Authorization;

public class PermissionChecker : PermissionChecker<Role, User>
{
    public PermissionChecker(UserManager userManager)
        : base(userManager)
    {
    }
}
