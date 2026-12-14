using Abp.Application.Services;
using Abp.Authorization;
using HarnessSample.Authorization.Accounts;
using HarnessSample.Controllers;
using HarnessSample.Web.Host.Startup;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Shouldly;
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using Xunit;

namespace HarnessSample.SecurityTests;

/// <summary>
/// T01: every remotely callable application service method (ABP dynamic Web API) and API controller
/// action requires authorisation, unless it is on Security/anonymous-allowlist.txt.
/// </summary>
public class T01_UnauthenticatedRejectionTests
{
    private static readonly Assembly[] ScannedAssemblies =
    {
        typeof(AccountAppService).Assembly,          // HarnessSample.Application (dynamic API)
        typeof(TokenAuthController).Assembly,        // HarnessSample.Web.Core
        typeof(HarnessSampleWebHostModule).Assembly, // HarnessSample.Web.Host
    };

    [Fact]
    public void T01_every_remote_method_requires_authorisation_unless_allowlisted()
    {
        var allowlist = LoadAllowlist();
        var endpoints = FindRemoteMethods().ToList();

        endpoints.Count.ShouldBeGreaterThan(20, "the reflection scan found too few methods; it is probably broken");

        var anonymous = endpoints
            .Where(e => !RequiresAuthorisation(e.Type, e.Method))
            .Select(e => e.Type.FullName + "." + e.Method.Name)
            .Distinct()
            .ToList();

        var notAllowlisted = anonymous.Where(name => !allowlist.Contains(name)).OrderBy(n => n).ToList();
        notAllowlisted.ShouldBeEmpty(
            "these methods can be called without authentication. Add [AbpAuthorize] or, if anonymous access is intended, " +
            "add them to Security/anonymous-allowlist.txt with a reason");
    }

    [Fact]
    public void T01_allowlist_has_no_stale_entries()
    {
        var known = FindRemoteMethods().Select(e => e.Type.FullName + "." + e.Method.Name).ToHashSet();
        var stale = LoadAllowlist().Where(entry => !known.Contains(entry)).ToList();
        stale.ShouldBeEmpty("allowlist entries that match no method");
    }

    private static IEnumerable<(Type Type, MethodInfo Method)> FindRemoteMethods()
    {
        foreach (var type in ScannedAssemblies.SelectMany(a => a.GetTypes()))
        {
            if (!type.IsClass || type.IsAbstract || !type.IsPublic)
            {
                continue;
            }

            var isAppService = typeof(IApplicationService).IsAssignableFrom(type);
            var isController = typeof(ControllerBase).IsAssignableFrom(type);
            if (!isAppService && !isController)
            {
                continue;
            }

            if (IsRemoteServiceDisabled(type))
            {
                continue;
            }

            foreach (var method in type.GetMethods(BindingFlags.Public | BindingFlags.Instance))
            {
                if (method.IsSpecialName || method.DeclaringType == typeof(object) || IsRemoteServiceDisabled(method))
                {
                    continue;
                }

                if (method.GetCustomAttributes<NonActionAttribute>(true).Any())
                {
                    continue;
                }

                var declaringAssembly = method.DeclaringType!.Assembly;
                var declaredInScannedCode = ScannedAssemblies.Contains(declaringAssembly);

                // Inherited CRUD methods (GetAsync, GetAllAsync, CreateAsync, ...) are exposed too.
                var inheritedCrudMethod = isAppService &&
                    method.DeclaringType.Namespace == "Abp.Application.Services" &&
                    method.DeclaringType.Name.Contains("CrudAppService");

                if (declaredInScannedCode || inheritedCrudMethod)
                {
                    yield return (type, method);
                }
            }
        }
    }

    private static bool IsRemoteServiceDisabled(MemberInfo member)
    {
        return member.GetCustomAttributes<RemoteServiceAttribute>(true).Any(a => !a.IsEnabled);
    }

    /// <summary>
    /// Mirrors ABP's AuthorizationHelper: method attributes win, then attributes on the concrete type.
    /// </summary>
    private static bool RequiresAuthorisation(Type type, MethodInfo method)
    {
        var methodAttributes = method.GetCustomAttributes(true);
        if (methodAttributes.Any(IsAllowAnonymous))
        {
            return false;
        }

        if (methodAttributes.Any(IsAuthorize))
        {
            return true;
        }

        var typeAttributes = type.GetCustomAttributes(true);
        if (typeAttributes.Any(IsAllowAnonymous))
        {
            return false;
        }

        return typeAttributes.Any(IsAuthorize);
    }

    private static bool IsAllowAnonymous(object attribute)
    {
        return attribute is IAbpAllowAnonymousAttribute || attribute is IAllowAnonymous;
    }

    private static bool IsAuthorize(object attribute)
    {
        return attribute is IAbpAuthorizeAttribute || attribute is IAuthorizeData;
    }

    private static HashSet<string> LoadAllowlist()
    {
        var path = Path.Combine(AppContext.BaseDirectory, "Security", "anonymous-allowlist.txt");
        return File.ReadAllLines(path)
            .Select(line => line.Split('#')[0].Trim())
            .Where(line => line.Length > 0)
            .ToHashSet();
    }
}
