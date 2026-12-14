using Abp;
using Abp.AspNetCore;
using Abp.AspNetCore.Dependency;
using Abp.Dependency;
using Abp.Modules;

using Castle.Facilities.Logging;
using Castle.MicroKernel.Registration;
using HarnessSample.EntityFrameworkCore;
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
using System.Net.Http;
using System.Threading.Tasks;
using Xunit;

namespace HarnessSample.ProductionExposureTests;

/// <summary>
/// Hosts the real HarnessSample.Web.Host Startup (its real Configure pipeline) in the Production
/// environment on a TestServer. Only the database is swapped for EF Core in-memory, so no SQL Server
/// is needed. Secrets come from TestSecrets through environment variables, as in App Service.
/// </summary>
public sealed class ProductionWebHostFixture : IAsyncLifetime
{
    private IHost _host;

    public HttpClient Client { get; private set; }

    public async Task InitializeAsync()
    {
        var iocManager = new IocManager();
        ProductionHostStartup.IocManager = iocManager;

        _host = new HostBuilder()
            .ConfigureWebHost(web => web
                .UseTestServer()
                .UseEnvironment(Environments.Production)
                .UseContentRoot(Path.Combine(SecurityTestSetup.RepoRoot, "src", "HarnessSample.Web.Host"))
                .UseSetting(WebHostDefaults.ApplicationKey, typeof(HarnessSampleWebHostModule).Assembly.FullName)
                .UseStartup<ProductionHostStartup>())
            .UseCastleWindsor(iocManager.IocContainer)
            .Build();

        await _host.StartAsync();
        Client = _host.GetTestClient();
    }

    public async Task DisposeAsync()
    {
        if (_host != null)
        {
            await _host.StopAsync();
            _host.Dispose();
        }
    }
}

/// <summary>The real Web.Host Startup with an in-memory database.</summary>
public class ProductionHostStartup : Startup
{
    internal static IIocManager IocManager;

    public ProductionHostStartup(IWebHostEnvironment env) : base(env)
    {
    }

    protected override void AddAbp(IServiceCollection services)
    {
        services.AddEntityFrameworkInMemoryDatabase();
        services.AddAbpWithoutCreatingServiceProvider<ProductionHostTestModule>(options =>
        {
            options.IocManager = IocManager;
            options.IocManager.IocContainer.AddFacility<LoggingFacility>(f => f.LogUsing<Castle.Core.Logging.NullLogFactory>());
        });
    }

    public override void Configure(IApplicationBuilder app, IWebHostEnvironment env, ILoggerFactory loggerFactory)
    {
        var builder = new DbContextOptionsBuilder<HarnessSampleDbContext>();
        builder.UseInMemoryDatabase(Guid.NewGuid().ToString()).UseInternalServiceProvider(app.ApplicationServices);
        IocManager.IocContainer.Register(
            Component.For<DbContextOptions<HarnessSampleDbContext>>()
                .Instance(builder.Options)
                .LifestyleSingleton());

        base.Configure(app, env, loggerFactory);
    }
}

[DependsOn(typeof(HarnessSampleWebHostModule))]
public class ProductionHostTestModule : AbpModule
{
    public ProductionHostTestModule(HarnessSampleEntityFrameworkModule entityFrameworkModule)
    {
        entityFrameworkModule.SkipDbContextRegistration = true;
    }

    public override void PreInitialize()
    {
        Configuration.UnitOfWork.IsTransactional = false; // EF Core in-memory does not support transactions.
    }
}
