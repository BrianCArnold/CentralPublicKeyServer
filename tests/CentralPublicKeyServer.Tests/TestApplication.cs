using System.Net.Http.Json;
using CentralPublicKeyServer.Api.Data;
using CentralPublicKeyServer.Api.GitHub;
using CentralPublicKeyServer.Api.Ldap;
using CentralPublicKeyServer.Api.Users;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;

namespace CentralPublicKeyServer.Tests;

/// <summary>
/// Runs the real application — real routing, real cookie authentication, real authorization —
/// against a SQLite database and a stand-in directory. The point of testing it this way is that
/// the guards on the administrative endpoints are the thing being checked, and those live in
/// the pipeline rather than in any one method.
/// </summary>
internal sealed class TestApplication : WebApplicationFactory<Program>
{
    private readonly SqliteConnection _connection = new("DataSource=:memory:");

    public TestApplication()
    {
        // A SQLite in-memory database lasts exactly as long as a connection to it does, so this
        // one is held open for the lifetime of the factory.
        _connection.Open();
    }

    /// <summary>Login names the application is configured to treat as administrators.</summary>
    public List<string> Administrators { get; } = [];

    /// <summary>Accounts the stand-in directory will accept, keyed by login name.</summary>
    public FakeDirectory Directory { get; } = new();

    /// <summary>Stands in for github.com; tests say which accounts publish which key lines.</summary>
    public FakeGitHubKeys GitHub { get; } = new();

    /// <summary>The clock the application runs on, so a test can move the directory cache along.</summary>
    public TestTime Clock { get; } = new();

    /// <summary>
    /// Raised well above the shipped default so that a test doing several imports is not
    /// throttled. One test lowers it deliberately.
    /// </summary>
    public int ImportsPerMinute { get; set; } = 1000;

    /// <summary>The shipped default, lowered by tests that need to reach the limit.</summary>
    public int MaxKeysPerUser { get; set; } = 25;

    /// <summary>Whether the GitHub import is offered, as App:AllowGitHubImport.</summary>
    public bool AllowGitHubImport { get; set; } = true;

    /// <summary>
    /// Left at the shipped default so the ordinary tests run the way a deployment does, with
    /// every key page checked against the directory.
    /// </summary>
    public bool VerifyAccountsInDirectory { get; set; } = true;

    /// <summary>
    /// The directory check needs one of these. The stand-in directory ignores the value, but
    /// the application refuses to start when the check is on without it, which is worth a test.
    /// </summary>
    public string LookupBindDn { get; set; } = "CN=svc,OU=Service Accounts,DC=corp,DC=example,DC=com";

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.UseEnvironment(Environments.Production);

        // UseSetting rather than ConfigureAppConfiguration: Program reads App:RequireHttps and
        // the rest while building, which happens before any ConfigureAppConfiguration callback
        // the factory registers would run.
        var settings = new Dictionary<string, string?>
        {
            ["ConnectionStrings:Default"] = "Server=unused;Database=cpks;User Id=unused;Password=unused;",
            ["App:PublicBaseUrl"] = "https://keys.example.com",
            // The test client speaks plain HTTP, so the HTTPS redirect and the __Host- cookie
            // prefix would both get in the way of exercising anything else.
            ["App:RequireHttps"] = "false",
            ["App:ApplyMigrationsAtStartup"] = "false",
            ["Ldap:Host"] = "directory.example.com",
            ["Ldap:SearchBase"] = "dc=example,dc=com",
            // The domain the stand-in directory answers to, so the qualified login name forms
            // are the same ones a deployment against a real domain would accept.
            ["Ldap:NetBiosDomain"] = TestDomain.NetBiosName,
            ["Ldap:DomainName"] = TestDomain.DnsName,
            ["App:ImportsPerMinute"] = ImportsPerMinute.ToString(),
            ["App:MaxKeysPerUser"] = MaxKeysPerUser.ToString(),
            ["App:AllowGitHubImport"] = AllowGitHubImport ? "true" : "false",
            ["App:VerifyAccountsInDirectory"] = VerifyAccountsInDirectory ? "true" : "false",
            ["Ldap:LookupBindDn"] = LookupBindDn,
        };

        for (var i = 0; i < Administrators.Count; i++)
        {
            settings[$"App:Administrators:{i}"] = Administrators[i];
        }

        foreach (var (key, value) in settings)
        {
            builder.UseSetting(key, value);
        }

        builder.ConfigureServices(services =>
        {
            // EF Core keeps the registered options action as its own service, so dropping the
            // options object alone would leave the MySQL provider configured alongside SQLite.
            services.RemoveAll<IDbContextOptionsConfiguration<AppDbContext>>();
            services.RemoveAll<DbContextOptions<AppDbContext>>();
            services.RemoveAll<DbContextOptions>();
            services.AddDbContext<AppDbContext>(options => options.UseSqlite(_connection));

            services.RemoveAll<ILdapAuthenticator>();
            services.AddSingleton<ILdapAuthenticator>(Directory);

            services.RemoveAll<IDirectoryLookup>();
            services.AddSingleton<IDirectoryLookup>(Directory);

            services.RemoveAll<IGitHubKeySource>();
            services.AddSingleton<IGitHubKeySource>(GitHub);

            services.RemoveAll<TimeProvider>();
            services.AddSingleton<TimeProvider>(Clock);
        });
    }

    protected override IHost CreateHost(IHostBuilder builder)
    {
        var host = base.CreateHost(builder);

        using var scope = host.Services.CreateScope();
        scope.ServiceProvider.GetRequiredService<AppDbContext>().Database.EnsureCreated();

        return host;
    }

    /// <summary>A client that keeps cookies and sends the anti-forgery token back, as a browser does.</summary>
    public TestClient CreateTestClient() =>
        new(CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false }));

    /// <summary>Runs a block against the database directly, for arranging and for checking results.</summary>
    public async Task WithDbAsync(Func<AppDbContext, Task> action)
    {
        using var scope = Services.CreateScope();
        await action(scope.ServiceProvider.GetRequiredService<AppDbContext>());
    }

    protected override void Dispose(bool disposing)
    {
        base.Dispose(disposing);

        if (disposing)
        {
            _connection.Dispose();
        }
    }
}

/// <summary>The domain the stand-in directory answers to.</summary>
internal static class TestDomain
{
    public const string NetBiosName = "CORP";

    public const string DnsName = "corp.example.com";

    public static DirectoryDomains Domains { get; } = new(NetBiosName, DnsName, []);
}

/// <summary>
/// Stands in for the directory. Tests say who exists and who is in the administrators group;
/// no LDAP server is involved.
///
/// It takes the login name apart the way a directory would, so that a test signing in as
/// CORP\alice exercises the same parsing the application does rather than a second copy of the
/// rules written for the test.
/// </summary>
internal sealed class FakeDirectory : ILdapAuthenticator, IDirectoryLookup
{
    private readonly Dictionary<string, (string Password, bool IsAdministrator)> _accounts = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Set to make every lookup report this instead of answering from the accounts.</summary>
    public DirectoryLookupStatus? LookupStatusOverride { get; set; }

    /// <summary>Names the application has asked about, in order, so a test can check which.</summary>
    public List<string> LookedUp { get; } = [];

    /// <summary>Adds an account to the directory. It has no account here until it signs in.</summary>
    public FakeDirectory Add(string username, string password = "pass", bool isDirectoryAdministrator = false)
    {
        _accounts[username] = (password, isDirectoryAdministrator);
        return this;
    }

    /// <summary>Takes an account out of the directory, as deleting it there would.</summary>
    public FakeDirectory Remove(string username)
    {
        _accounts.Remove(username);
        return this;
    }

    public Task<LdapAuthenticationResult> AuthenticateAsync(
        string username,
        string password,
        CancellationToken cancellationToken)
    {
        // A name qualified with a domain this directory does not answer to is not a name here.
        if (!LoginName.TryParse(username, TestDomain.Domains, out var login))
        {
            return Task.FromResult(LdapAuthenticationResult.Failure(LdapAuthenticationStatus.InvalidCredentials));
        }

        if (!_accounts.TryGetValue(login.Account, out var account) || account.Password != password)
        {
            return Task.FromResult(LdapAuthenticationResult.Failure(LdapAuthenticationStatus.InvalidCredentials));
        }

        return Task.FromResult(LdapAuthenticationResult.Success(new DirectoryUser(
            Username: login.Account,
            DisplayName: login.Account,
            Email: $"{login.Account}@{TestDomain.DnsName}",
            DistinguishedName: $"CN={login.Account},OU=Users,DC=corp,DC=example,DC=com",
            IsDirectoryAdministrator: account.IsAdministrator)));
    }

    public Task<DirectoryAccountResult> FindAccountAsync(
        string accountName,
        CancellationToken cancellationToken)
    {
        lock (LookedUp)
        {
            LookedUp.Add(accountName);
        }

        if (LookupStatusOverride is { } status)
        {
            return Task.FromResult(new DirectoryAccountResult(status));
        }

        return Task.FromResult(_accounts.ContainsKey(accountName)
            ? DirectoryAccountResult.Found(accountName)
            : DirectoryAccountResult.NotFound);
    }
}

/// <summary>
/// Stands in for github.com. Tests say which accounts publish what; no request leaves the test.
///
/// It still runs the real username validation, so a test using a name GitHub could not have
/// issued gets the same refusal the live source would give rather than a convenient fake answer.
/// </summary>
internal sealed class FakeGitHubKeys : IGitHubKeySource
{
    private readonly Dictionary<string, string[]> _accounts = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Set to make every fetch report this instead of answering from the accounts.</summary>
    public GitHubKeyFetchStatus? StatusOverride { get; set; }

    /// <summary>How many times the application went looking, so a test can assert it did not.</summary>
    public int FetchCount { get; private set; }

    public FakeGitHubKeys Add(string username, params string[] keyLines)
    {
        _accounts[username] = keyLines;
        return this;
    }

    public Task<GitHubKeyFetch> FetchAsync(string username, CancellationToken cancellationToken)
    {
        FetchCount++;

        if (!GitHubUsername.IsValid(username))
        {
            return Task.FromResult(GitHubKeyFetch.Failure(GitHubKeyFetchStatus.InvalidUsername));
        }

        if (StatusOverride is { } status)
        {
            return Task.FromResult(GitHubKeyFetch.Failure(status));
        }

        return Task.FromResult(_accounts.TryGetValue(username, out var lines)
            ? GitHubKeyFetch.Success(lines)
            : GitHubKeyFetch.Failure(GitHubKeyFetchStatus.NotFound));
    }
}

/// <summary>
/// An HttpClient wrapper that does what the browser does for the front end: carries the session
/// cookie and echoes the anti-forgery cookie back in the header the server expects.
/// </summary>
internal sealed class TestClient(HttpClient client)
{
    public HttpClient Raw { get; } = client;

    private string? _antiforgeryToken;

    public async Task<HttpResponseMessage> SignInAsync(string username, string password = "pass")
    {
        // The token is bound to the identity on the response, so one unauthenticated call is
        // needed to be issued a token the sign-in post can use.
        await SendAsync(HttpMethod.Get, "/api/auth/me");
        return await SendAsync(HttpMethod.Post, "/api/auth/login", new { username, password });
    }

    public async Task<HttpResponseMessage> SendAsync(HttpMethod method, string path, object? body = null)
    {
        var request = new HttpRequestMessage(method, path);

        if (body is not null)
        {
            request.Content = JsonContent.Create(body);
        }

        if (_antiforgeryToken is not null)
        {
            request.Headers.Add("X-XSRF-TOKEN", _antiforgeryToken);
        }

        var response = await Raw.SendAsync(request);
        CaptureAntiforgeryToken(response);
        return response;
    }

    private void CaptureAntiforgeryToken(HttpResponseMessage response)
    {
        if (!response.Headers.TryGetValues("Set-Cookie", out var cookies))
        {
            return;
        }

        foreach (var cookie in cookies)
        {
            if (cookie.StartsWith("XSRF-TOKEN=", StringComparison.Ordinal))
            {
                _antiforgeryToken = cookie["XSRF-TOKEN=".Length..].Split(';')[0];
            }
        }
    }
}
