// ------------------------------------------------------------------------------------------------
// EXAMPLE INTEGRATION TEST HOST. Not compiled or run in this repo (see README.md in this folder).
//
// Hosts the real HarnessSample.Web.Host Startup (its real middleware, authentication, tenant
// resolution and dynamic API controllers) on an in-process TestServer, with the database swapped
// for EF Core in-memory. One host serves every test in the project (an xUnit collection fixture):
// ASP.NET Boilerplate keeps process-wide state, so a second host in the same process is unsafe.
//
// It was written for the sample ASP.NET Boilerplate app the harness was first tested on, so its
// namespaces, base classes and assemblies are that app's. Use it as a model for your own app.
// ------------------------------------------------------------------------------------------------

using Abp.AspNetCore;
using Abp.AspNetCore.Dependency;
using Abp.Configuration.Startup;
using Abp.Dependency;
using Abp.Domain.Uow;
using Abp.EntityFrameworkCore.Uow;
using Abp.Modules;
using Abp.MultiTenancy;
using Castle.Facilities.Logging;
using Castle.MicroKernel.Registration;
using HarnessSample.Authorization.Users;
using HarnessSample.EntityFrameworkCore;
using HarnessSample.EntityFrameworkCore.Seed.Tenants;
using HarnessSample.MultiTenancy;
using HarnessSample.Tests;
using HarnessSample.Web.Host.Startup;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.TestHost;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using System;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Runtime.CompilerServices;
using System.Text.Json;
using System.Threading.Tasks;
using Xunit;

namespace HarnessSample.IntegrationTests;

internal static class IntegrationTestSetup
{
    /// <summary>
    /// Runs before any test code, so the generated pass phrase, signing key and admin seed password
    /// are in the environment before the app's modules read them. Nothing is committed or reused.
    /// </summary>
    [ModuleInitializer]
    internal static void Initialise()
    {
        TestSecrets.EnsureInitialised();
    }

    /// <summary>The repository root: the folder that holds HarnessSample.sln.</summary>
    public static string RepoRoot
    {
        get
        {
            var dir = new DirectoryInfo(AppContext.BaseDirectory);
            while (dir != null && !File.Exists(Path.Combine(dir.FullName, "HarnessSample.sln")))
            {
                dir = dir.Parent;
            }

            return dir?.FullName ?? throw new InvalidOperationException("Could not find HarnessSample.sln above " + AppContext.BaseDirectory);
        }
    }
}

[CollectionDefinition(Name)]
public class IntegrationHostCollection : ICollectionFixture<IntegrationTestHost>
{
    public const string Name = "integration host";
}

/// <summary>
/// The Web.Host on a TestServer. The seeded Default tenant (id 1) and a second tenant created here
/// ("other") each have an admin user whose password is the generated <see cref="TestSecrets.AdminPassword"/>.
/// </summary>
public sealed class IntegrationTestHost : IAsyncLifetime
{
    public const string DefaultTenancyName = AbpTenantBase.DefaultTenantName;
    public const string OtherTenancyName = "other";

    private IHost _host;

    public IIocManager IocManager { get; private set; }

    /// <summary>
    /// The header the app reads the tenant id from (ASP.NET Boilerplate's TenantIdResolveKey; the
    /// name has changed between versions, so it is read from the app, not written here).
    /// </summary>
    public string TenantHeader { get; private set; }

    public int DefaultTenantId { get; private set; }

    public int OtherTenantId { get; private set; }

    public async Task InitializeAsync()
    {
        IocManager = new IocManager();
        IntegrationTestStartup.IocManager = IocManager;

        _host = new HostBuilder()
            .ConfigureWebHost(web => web
                .UseTestServer()
                .UseEnvironment("IntegrationTest")
                .UseContentRoot(Path.Combine(IntegrationTestSetup.RepoRoot, "src", "HarnessSample.Web.Host"))
                .UseSetting(WebHostDefaults.ApplicationKey, typeof(HarnessSampleWebHostModule).Assembly.FullName)
                .UseStartup<IntegrationTestStartup>())
            .UseCastleWindsor(IocManager.IocContainer)
            .Build();

        await _host.StartAsync();
        TenantHeader = IocManager.Resolve<IMultiTenancyConfig>().TenantIdResolveKey;

        // The app seeds the host and the Default tenant on start (into the in-memory database).
        // A second tenant gives the tenant tests something to keep apart.
        DefaultTenantId = WithHostDbContext(db => db.Tenants.Single(t => t.TenancyName == DefaultTenancyName).Id);
        OtherTenantId = WithHostDbContext(db =>
        {
            var tenant = db.Tenants.Add(new Tenant(OtherTenancyName, "Other tenant")).Entity;
            db.SaveChanges();
            new TenantRoleAndUserBuilder(db, tenant.Id).Create();
            return tenant.Id;
        });
    }

    public async Task DisposeAsync()
    {
        if (_host != null)
        {
            await _host.StopAsync();
            _host.Dispose();
        }
    }

    /// <summary>An HTTP client for the in-process host. Pass a tenant id to send the tenant header.</summary>
    public HttpClient CreateClient(int? tenantId = null, string accessToken = null)
    {
        var client = _host.GetTestClient();
        if (tenantId.HasValue)
        {
            client.DefaultRequestHeaders.Add(TenantHeader, tenantId.Value.ToString());
        }

        if (accessToken != null)
        {
            client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", accessToken);
        }

        return client;
    }

    /// <summary>POST /api/TokenAuth/Authenticate, as the app's own clients sign in.</summary>
    public async Task<HttpResponseMessage> PostSignInAsync(int? tenantId, string userName, string password)
    {
        using var client = CreateClient(tenantId);
        return await client.PostAsJsonAsync("/api/TokenAuth/Authenticate", new
        {
            userNameOrEmailAddress = userName,
            password,
        });
    }

    /// <summary>Signs in and returns the access token; fails the test with the server's answer if sign-in fails.</summary>
    public async Task<string> SignInAsync(int? tenantId, string userName, string password)
    {
        using var response = await PostSignInAsync(tenantId, userName, password);
        var body = await response.Content.ReadAsStringAsync();
        if (!response.IsSuccessStatusCode)
        {
            throw new InvalidOperationException($"Sign-in as {userName} failed: {(int)response.StatusCode} {body}");
        }

        return Result(body).GetProperty("accessToken").GetString();
    }

    /// <summary>
    /// Creates an active user with no roles (so no permissions) through the app's UserManager,
    /// the same path the user admin screens use. Returns the user name; the password is the one given.
    /// </summary>
    public async Task<string> CreateUserWithoutRolesAsync(int tenantId, string password)
    {
        var userName = "lowpriv." + Guid.NewGuid().ToString("N")[..8];
        var unitOfWorkManager = IocManager.Resolve<IUnitOfWorkManager>();
        using (var uow = unitOfWorkManager.Begin())
        using (unitOfWorkManager.Current.SetTenantId(tenantId))
        {
            var userManager = IocManager.Resolve<UserManager>();
            await userManager.InitializeOptionsAsync(tenantId);
            var user = new User
            {
                TenantId = tenantId,
                UserName = userName,
                Name = "Low",
                Surname = "Privilege",
                EmailAddress = userName + "@example.com",
                IsEmailConfirmed = true,
                IsActive = true,
            };
            var result = await userManager.CreateAsync(user, password);
            if (!result.Succeeded)
            {
                throw new InvalidOperationException("Could not create the test user: " + string.Join("; ", result.Errors.Select(e => e.Description)));
            }

            await uow.CompleteAsync();
        }

        return userName;
    }

    /// <summary>A password that meets the app's password rules, new for each call.</summary>
    public static string NewPassword() => "Aa1!" + Guid.NewGuid().ToString("N")[..20];

    /// <summary>The "result" object of an ASP.NET Boilerplate wrapped answer ({ result, success, error, ... }).</summary>
    public static JsonElement Result(string body)
    {
        using var document = JsonDocument.Parse(body);
        return document.RootElement.GetProperty("result").Clone();
    }

    private T WithHostDbContext<T>(Func<HarnessSampleDbContext, T> action)
    {
        var unitOfWorkManager = IocManager.Resolve<IUnitOfWorkManager>();
        using var uow = unitOfWorkManager.Begin();
        using (unitOfWorkManager.Current.SetTenantId(null))
        {
            var db = unitOfWorkManager.Current.GetDbContext<HarnessSampleDbContext>(MultiTenancySides.Host);
            db.SuppressAutoSetTenantId = true;
            var result = action(db);
            uow.Complete();
            return result;
        }
    }
}

/// <summary>The real Web.Host Startup with an in-memory database (nothing else is replaced).</summary>
public class IntegrationTestStartup : Startup
{
    internal static IIocManager IocManager;

    public IntegrationTestStartup(IWebHostEnvironment env) : base(env)
    {
    }

    protected override void AddAbp(IServiceCollection services)
    {
        services.AddEntityFrameworkInMemoryDatabase();
        services.AddAbpWithoutCreatingServiceProvider<IntegrationTestModule>(options =>
        {
            options.IocManager = IocManager;
            options.IocManager.IocContainer.AddFacility<LoggingFacility>(f => f.LogUsing<Castle.Core.Logging.NullLogFactory>());
        });
    }

    public override void Configure(IApplicationBuilder app, IWebHostEnvironment env, ILoggerFactory loggerFactory)
    {
        var builder = new DbContextOptionsBuilder<HarnessSampleDbContext>();
        builder.UseInMemoryDatabase("integration-" + Guid.NewGuid().ToString("N")).UseInternalServiceProvider(app.ApplicationServices);
        IocManager.IocContainer.Register(
            Component.For<DbContextOptions<HarnessSampleDbContext>>()
                .Instance(builder.Options)
                .LifestyleSingleton());

        base.Configure(app, env, loggerFactory);
    }
}

[DependsOn(typeof(HarnessSampleWebHostModule))]
public class IntegrationTestModule : AbpModule
{
    public IntegrationTestModule(HarnessSampleEntityFrameworkModule entityFrameworkModule)
    {
        // The app's own registration would point the DbContext at the connection string; the
        // in-memory options above replace it, so no test can reach a real database.
        entityFrameworkModule.SkipDbContextRegistration = true;
    }

    public override void PreInitialize()
    {
        Configuration.UnitOfWork.IsTransactional = false; // EF Core in-memory does not support transactions.
    }
}
