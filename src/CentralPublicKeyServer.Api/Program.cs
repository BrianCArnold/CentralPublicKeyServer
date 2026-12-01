using System.Threading.RateLimiting;
using CentralPublicKeyServer.Api.Configuration;
using CentralPublicKeyServer.Api.Data;
using CentralPublicKeyServer.Api.Endpoints;
using CentralPublicKeyServer.Api.GitHub;
using CentralPublicKeyServer.Api.Ldap;
using CentralPublicKeyServer.Api.Ssh;
using CentralPublicKeyServer.Api.Ssh.Server;
using CentralPublicKeyServer.Api.Users;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection.Extensions;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddOptions<AppOptions>()
    .Bind(builder.Configuration.GetSection(AppOptions.SectionName))
    .ValidateDataAnnotations()
    .ValidateOnStart();

builder.Services.AddOptions<LdapOptions>()
    .Bind(builder.Configuration.GetSection(LdapOptions.SectionName))
    .ValidateDataAnnotations()
    .Validate(
        options => !(options.UseSsl && options.UseStartTls),
        "Set either Ldap:UseSsl or Ldap:UseStartTls, not both.")
    .Validate(
        options => options.UseSsl || options.UseStartTls || options.AllowPlaintextConnection,
        "Refusing to send directory passwords in the clear. Enable Ldap:UseSsl or Ldap:UseStartTls, " +
        "or set Ldap:AllowPlaintextConnection for a local development directory.")
    .ValidateOnStart();

// Cookie flags, HSTS and the redirect all hinge on this, so it is read once up front.
var requireHttps = builder.Configuration.GetValue(
    "App:RequireHttps",
    !builder.Environment.IsDevelopment());

var connectionString = builder.Configuration.GetConnectionString("Default")
    ?? throw new InvalidOperationException("ConnectionStrings:Default is not configured.");

// Pinned rather than auto-detected: auto-detection opens a connection during startup, which
// makes the application fail to boot whenever the database is merely slow to come up.
var serverVersion = ServerVersion.Parse(
    builder.Configuration.GetValue<string>("Database:ServerVersion") ?? "11.4.0-mariadb");

builder.Services.AddDbContext<AppDbContext>(options =>
    options.UseMySql(connectionString, serverVersion, mySql => mySql.EnableRetryOnFailure()));

builder.Services.AddHealthChecks().AddDbContextCheck<AppDbContext>("database");

builder.Services.AddScoped<SshPublicKeyParser>();
builder.Services.AddScoped<ILdapAuthenticator, LdapAuthenticator>();
builder.Services.AddScoped<IDirectoryLookup, LdapDirectoryLookup>();

// Singleton, because what it remembers has to outlive the request that fetched it; that memory
// is the whole feature.
builder.Services.AddSingleton<IDirectoryAccountCache, DirectoryAccountCache>();
builder.Services.TryAddSingleton(TimeProvider.System);

// Refusing to start beats starting with the check silently doing nothing. The same reasoning
// as the plaintext-bind refusal above: a security setting that is on but inert is worse than
// one that is off, because somebody believes it is working.
if (builder.Configuration.GetValue("App:VerifyAccountsInDirectory", true)
    && string.IsNullOrWhiteSpace(builder.Configuration["Ldap:LookupBindDn"]))
{
    throw new InvalidOperationException(
        "App:VerifyAccountsInDirectory is on, which needs an account to look names up with: "
        + "nobody is signed in when keys are fetched, so there is no user credential to borrow. "
        + "Set Ldap:LookupBindDn and Ldap:LookupBindPassword, or set "
        + "App:VerifyAccountsInDirectory to false.");
}
builder.Services.AddScoped<IGitHubKeySource, GitHubKeySource>();
builder.Services.AddScoped<DirectorySignIn>();
builder.Services.AddScoped<SshKeyInstaller>();

builder.Services.AddOptions<SshServerOptions>()
    .Bind(builder.Configuration.GetSection(SshServerOptions.SectionName))
    .ValidateDataAnnotations()
    .ValidateOnStart();

builder.Services.AddHostedService<SshServerHostedService>();

builder.Services.AddHttpClient(GitHubKeySource.HttpClientName, client =>
{
    // Fixed here rather than taken from the request, so the only thing the user controls is the
    // account name appended to it.
    client.BaseAddress = new Uri("https://github.com/");
    client.Timeout = TimeSpan.FromSeconds(10);
    client.DefaultRequestHeaders.Accept.ParseAdd("text/plain");

    // Generic on purpose: this says which software is calling, and nothing about who is using it.
    client.DefaultRequestHeaders.UserAgent.ParseAdd("CentralPublicKeyServer");
})
.ConfigurePrimaryHttpMessageHandler(() => new HttpClientHandler
{
    // Redirects are followed by hand in GitHubKeySource, and only when they stay on github.com.
    // Left on, a Location header could send this server's request anywhere at all.
    AllowAutoRedirect = false,
});
builder.Services.AddScoped<AntiforgeryValidationFilter>();
builder.Services.AddScoped<ActiveUserFilter>();

builder.Services.AddAntiforgery(options =>
{
    options.HeaderName = "X-XSRF-TOKEN";

    // The __Host- prefix pins the cookie to this exact origin, but browsers reject a __Host-
    // cookie that is not also marked Secure, so it can only be used where TLS is in play.
    options.Cookie.Name = requireHttps ? "__Host-cpks-antiforgery" : "cpks-antiforgery";
    options.Cookie.SameSite = SameSiteMode.Strict;
    options.Cookie.SecurePolicy = requireHttps
        ? CookieSecurePolicy.Always
        : CookieSecurePolicy.SameAsRequest;
});

var sessionLifetime = TimeSpan.FromMinutes(
    builder.Configuration.GetValue("App:SessionLifetimeMinutes", 480));

builder.Services
    .AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme)
    .AddCookie(options =>
    {
        options.Cookie.Name = "cpks.session";
        options.Cookie.HttpOnly = true;
        options.Cookie.SameSite = SameSiteMode.Strict;
        options.Cookie.SecurePolicy = requireHttps
            ? CookieSecurePolicy.Always
            : CookieSecurePolicy.SameAsRequest;
        options.ExpireTimeSpan = sessionLifetime;
        options.SlidingExpiration = true;

        // This is an API behind a single page app: answer with status codes rather than
        // redirecting to a login page that does not exist on the server.
        options.Events.OnRedirectToLogin = context =>
        {
            context.Response.StatusCode = StatusCodes.Status401Unauthorized;
            return Task.CompletedTask;
        };

        options.Events.OnRedirectToAccessDenied = context =>
        {
            context.Response.StatusCode = StatusCodes.Status403Forbidden;
            return Task.CompletedTask;
        };
    });

builder.Services.AddAuthorization(options =>
{
    // Administrative access rides on a role claim written at sign-in from configuration and
    // directory group membership. Nothing this application stores can add it, so there is no
    // row an attacker could edit to promote an account.
    options.AddPolicy(
        AdministratorPolicy.PolicyName,
        policy => policy.RequireAuthenticatedUser().RequireRole(AdministratorPolicy.RoleName));
});

builder.Services.AddRateLimiter(options =>
{
    options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;

    options.AddPolicy(RateLimitPolicies.Login, context =>
        RateLimitPartition.GetFixedWindowLimiter(
            context.Connection.RemoteIpAddress?.ToString() ?? "unknown",
            _ => new FixedWindowRateLimiterOptions
            {
                PermitLimit = builder.Configuration.GetValue("App:LoginAttemptsPerMinute", 10),
                Window = TimeSpan.FromMinutes(1),
                QueueLimit = 0,
            }));

    // Partitioned by account rather than by address: this one is reached only by signed-in
    // users, and the thing worth limiting is how often any one of them sends this server off to
    // fetch somebody else's page.
    options.AddPolicy(RateLimitPolicies.Import, context =>
        RateLimitPartition.GetFixedWindowLimiter(
            context.User.Identity?.Name ?? context.Connection.RemoteIpAddress?.ToString() ?? "unknown",
            _ => new FixedWindowRateLimiterOptions
            {
                PermitLimit = builder.Configuration.GetValue("App:ImportsPerMinute", 6),
                Window = TimeSpan.FromMinutes(1),
                QueueLimit = 0,
            }));
});

if (builder.Configuration.GetValue("App:TrustProxyHeaders", false))
{
    builder.Services.Configure<ForwardedHeadersOptions>(options =>
    {
        options.ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto;

        // Only safe because the application is expected to be reachable solely through the
        // reverse proxy; a directly reachable instance would let clients forge these headers.
        options.KnownIPNetworks.Clear();
        options.KnownProxies.Clear();
    });
}

var app = builder.Build();

if (app.Configuration.GetValue("App:TrustProxyHeaders", false))
{
    app.UseForwardedHeaders();
}

if (requireHttps)
{
    app.UseHsts();
    app.UseHttpsRedirection();
}

app.UseExceptionHandler(errorApp => errorApp.Run(async context =>
{
    context.Response.StatusCode = StatusCodes.Status500InternalServerError;
    context.Response.ContentType = "application/json";
    await context.Response.WriteAsJsonAsync(
        new CentralPublicKeyServer.Api.Contracts.ErrorResponse("Something went wrong. Try again."));
}));

app.UseDefaultFiles();
app.UseStaticFiles();

app.UseRouting();
app.UseRateLimiter();
app.UseAuthentication();

// Ahead of authorization so that a 401 still hands back a usable token, which is what lets the
// sign-in form post without a prior authenticated request.
app.UseAntiforgeryCookie();
app.UseAuthorization();

app.MapPublicKeyEndpoints();
app.MapAuthEndpoints();
app.MapKeyEndpoints();
app.MapAdminEndpoints();
app.MapHealthChecks("/healthz").AllowAnonymous();

// Any path the API does not claim belongs to the React router.
app.MapFallbackToFile("index.html");

if (app.Services.GetRequiredService<Microsoft.Extensions.Options.IOptions<AppOptions>>()
    .Value.ApplyMigrationsAtStartup)
{
    using var scope = app.Services.CreateScope();
    await scope.ServiceProvider.GetRequiredService<AppDbContext>().Database.MigrateAsync();
}

app.Run();

/// <summary>Exposed so the test host can start the application.</summary>
public partial class Program;
