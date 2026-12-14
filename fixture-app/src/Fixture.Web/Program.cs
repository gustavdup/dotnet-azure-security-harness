using Fixture.Web;
using Microsoft.AspNetCore.Authentication.Cookies;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme)
    .AddCookie(o =>
    {
        // An API answers 401, not a redirect to a login page.
        o.Events.OnRedirectToLogin = ctx => { ctx.Response.StatusCode = StatusCodes.Status401Unauthorized; return Task.CompletedTask; };
        o.Events.OnRedirectToAccessDenied = ctx => { ctx.Response.StatusCode = StatusCodes.Status403Forbidden; return Task.CompletedTask; };
    });
builder.Services.AddAuthorization();

var app = builder.Build();

if (app.Environment.IsDevelopment())
{
    app.UseDeveloperExceptionPage();
}
else
{
    app.UseExceptionHandler(e => e.Run(ctx => { ctx.Response.StatusCode = StatusCodes.Status500InternalServerError; return Task.CompletedTask; }));
    app.UseHsts();
}

app.UseHttpsRedirection();
app.UseAuthentication();
app.UseAuthorization();

app.MapGet("/health", () => Results.Ok("ok")).AllowAnonymous().WithName("Health");
app.MapGet("/api/orders", () => Results.Ok(Array.Empty<object>())).RequireAuthorization().WithName("ListOrders");
app.MapPost("/api/orders/check", (int quantity) => Results.Ok(OrderRules.IsValidQuantity(quantity)))
    .RequireAuthorization().WithName("CheckOrder");

app.Run();

/// <summary>Visible to the test projects (WebApplicationFactory).</summary>
public partial class Program;
