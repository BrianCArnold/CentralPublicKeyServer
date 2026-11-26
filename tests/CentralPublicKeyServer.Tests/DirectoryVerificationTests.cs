using System.Net;
using CentralPublicKeyServer.Api.Ldap;
using Xunit;

namespace CentralPublicKeyServer.Tests;

/// <summary>
/// A key page keeps publishing for as long as the account behind it exists in the directory.
/// Without this, deleting somebody in the directory would leave their keys being served here
/// until a person remembered to come and remove them — which is exactly the sort of tidying
/// that gets forgotten about a leaver.
/// </summary>
public class DirectoryVerificationTests
{
    [Fact]
    public async Task Keys_are_published_while_the_account_exists()
    {
        using var app = NewApplication();

        var user = app.CreateTestClient();
        await user.SignInAsync("brian.arnold");
        await AddKeyAsync(user);

        using var anonymous = app.CreateClient();

        Assert.StartsWith("ssh-ed25519 ", await anonymous.GetStringAsync("/keys/brian.arnold"));
    }

    [Fact]
    public async Task Keys_stop_being_published_once_the_account_leaves_the_directory()
    {
        using var app = NewApplication();

        var user = app.CreateTestClient();
        await user.SignInAsync("brian.arnold");
        await AddKeyAsync(user);

        using var anonymous = app.CreateClient();
        Assert.NotEqual(string.Empty, await anonymous.GetStringAsync("/keys/brian.arnold"));

        app.Directory.Remove("brian.arnold");

        // Still served, because the answer from a moment ago is still good. That is the cache
        // doing its job, not a failure.
        Assert.NotEqual(string.Empty, await anonymous.GetStringAsync("/keys/brian.arnold"));

        // Past the hour the directory has to answer again, and now it says no such account.
        app.Clock.Advance(TimeSpan.FromMinutes(61));

        Assert.Equal(string.Empty, await anonymous.GetStringAsync("/keys/brian.arnold"));
    }

    [Fact]
    public async Task An_account_the_directory_has_never_heard_of_publishes_nothing()
    {
        using var app = NewApplication();

        var user = app.CreateTestClient();
        await user.SignInAsync("brian.arnold");
        await AddKeyAsync(user);

        // Removed before anything was ever confirmed, so there is no remembered answer to fall
        // back on and the first request already finds nothing.
        app.Directory.Remove("brian.arnold");

        using var anonymous = app.CreateClient();

        Assert.Equal(string.Empty, await anonymous.GetStringAsync("/keys/brian.arnold"));
    }

    [Fact]
    public async Task An_unreachable_directory_with_nothing_remembered_publishes_nothing()
    {
        using var app = NewApplication();

        var user = app.CreateTestClient();
        await user.SignInAsync("brian.arnold");
        await AddKeyAsync(user);

        app.Directory.LookupStatusOverride = DirectoryLookupStatus.Unavailable;

        using var anonymous = app.CreateClient();

        // An empty file rather than an error: whatever is fetching this is an SSH server in the
        // middle of a login, and there is nothing else it could usefully be told.
        var response = await anonymous.GetAsync("/keys/brian.arnold");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(string.Empty, await response.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task An_outage_does_not_stop_keys_that_were_confirmed_recently()
    {
        using var app = NewApplication();

        var user = app.CreateTestClient();
        await user.SignInAsync("brian.arnold");
        await AddKeyAsync(user);

        using var anonymous = app.CreateClient();
        Assert.NotEqual(string.Empty, await anonymous.GetStringAsync("/keys/brian.arnold"));

        app.Directory.LookupStatusOverride = DirectoryLookupStatus.Unavailable;
        app.Clock.Advance(TimeSpan.FromMinutes(45));

        // Three quarters of an hour into an outage and SSH logins are still working, which is
        // the reason the answer is kept at all.
        Assert.NotEqual(string.Empty, await anonymous.GetStringAsync("/keys/brian.arnold"));
    }

    [Fact]
    public async Task The_directory_is_asked_about_the_account_and_not_about_its_alias()
    {
        using var app = NewApplication();

        var user = app.CreateTestClient();
        await user.SignInAsync("brian.arnold");
        await AddKeyAsync(user);

        var admin = app.CreateTestClient();
        await admin.SignInAsync("root");
        await admin.SendAsync(HttpMethod.Post, "/api/admin/users/brian.arnold/aliases", new { alias = "bca" });

        app.Directory.LookedUp.Clear();

        using var anonymous = app.CreateClient();
        Assert.StartsWith("ssh-ed25519 ", await anonymous.GetStringAsync("/keys/bca"));

        // An alias is a name this application invented; the directory has never heard of it, so
        // asking about it would find nothing and the page would go dark.
        Assert.DoesNotContain("bca", app.Directory.LookedUp);
        Assert.Contains("brian.arnold", app.Directory.LookedUp);
    }

    [Fact]
    public async Task The_check_can_be_turned_off()
    {
        using var app = NewApplication();
        app.VerifyAccountsInDirectory = false;

        var user = app.CreateTestClient();
        await user.SignInAsync("brian.arnold");
        await AddKeyAsync(user);

        app.Directory.Remove("brian.arnold");
        app.Directory.LookedUp.Clear();

        using var anonymous = app.CreateClient();

        Assert.StartsWith("ssh-ed25519 ", await anonymous.GetStringAsync("/keys/brian.arnold"));
        Assert.Empty(app.Directory.LookedUp);
    }

    [Fact]
    public void The_application_refuses_to_start_if_the_check_is_on_with_no_lookup_account()
    {
        using var app = NewApplication();
        app.LookupBindDn = string.Empty;

        // Starting with the check silently doing nothing would be worse than not starting:
        // somebody would believe key pages were following the directory when they were not.
        var error = Assert.ThrowsAny<Exception>(() => app.CreateClient());

        Assert.Contains("Ldap:LookupBindDn", Messages(error));
    }

    [Fact]
    public void Turning_the_check_off_needs_no_lookup_account()
    {
        using var app = NewApplication();
        app.VerifyAccountsInDirectory = false;
        app.LookupBindDn = string.Empty;

        using var client = app.CreateClient();

        Assert.NotNull(client);
    }

    private static string Messages(Exception error)
    {
        var all = new List<string>();

        for (var current = error; current is not null; current = current.InnerException)
        {
            all.Add(current.Message);
        }

        return string.Join(" | ", all);
    }

    private static TestApplication NewApplication()
    {
        var app = new TestApplication { Administrators = { "root" } };
        app.Directory.Add("root").Add("brian.arnold");
        return app;
    }

    private static async Task AddKeyAsync(TestClient client)
    {
        var response = await client.SendAsync(
            HttpMethod.Post,
            "/api/keys",
            new { name = "laptop", publicKey = TestKeys.Ed25519 });

        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
    }
}
