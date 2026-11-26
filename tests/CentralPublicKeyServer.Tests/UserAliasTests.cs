using System.Net;
using System.Net.Http.Json;
using CentralPublicKeyServer.Api.Contracts;
using Xunit;

namespace CentralPublicKeyServer.Tests;

/// <summary>
/// An alias publishes one account's keys under a second name. Because that name is the thing an
/// SSH server trusts, most of what matters is which names an alias is not allowed to be.
/// </summary>
public class UserAliasTests
{
    [Fact]
    public async Task An_alias_serves_the_same_keys_as_the_account()
    {
        using var app = NewApplication();

        var user = app.CreateTestClient();
        await user.SignInAsync("brian.arnold");
        await AddKeyAsync(user);

        var admin = app.CreateTestClient();
        await admin.SignInAsync("root");
        var added = await admin.SendAsync(HttpMethod.Post, "/api/admin/users/brian.arnold/aliases", new { alias = "bca" });

        Assert.Equal(HttpStatusCode.OK, added.StatusCode);

        using var anonymous = app.CreateClient();
        var byUsername = await anonymous.GetStringAsync("/keys/brian.arnold");
        var byAlias = await anonymous.GetStringAsync("/keys/bca");

        Assert.StartsWith("ssh-ed25519 ", byUsername);
        Assert.Equal(byUsername, byAlias);
    }

    [Fact]
    public async Task An_alias_is_matched_without_regard_to_case()
    {
        using var app = NewApplication();

        var user = app.CreateTestClient();
        await user.SignInAsync("brian.arnold");
        await AddKeyAsync(user);

        var admin = app.CreateTestClient();
        await admin.SignInAsync("root");
        await admin.SendAsync(HttpMethod.Post, "/api/admin/users/brian.arnold/aliases", new { alias = "BCA" });

        using var anonymous = app.CreateClient();
        Assert.StartsWith("ssh-ed25519 ", await anonymous.GetStringAsync("/keys/bca"));
    }

    [Fact]
    public async Task An_alias_cannot_take_a_name_that_is_already_an_account()
    {
        using var app = NewApplication();

        await app.CreateTestClient().SignInAsync("brian.arnold");
        await app.CreateTestClient().SignInAsync("someone.else");

        var admin = app.CreateTestClient();
        await admin.SignInAsync("root");

        // Allowing this would quietly hand someone.else's name to brian.arnold's keys.
        var response = await admin.SendAsync(
            HttpMethod.Post,
            "/api/admin/users/brian.arnold/aliases",
            new { alias = "someone.else" });

        Assert.Equal(HttpStatusCode.Conflict, response.StatusCode);
    }

    [Fact]
    public async Task An_alias_cannot_be_claimed_twice()
    {
        using var app = NewApplication();

        await app.CreateTestClient().SignInAsync("brian.arnold");
        await app.CreateTestClient().SignInAsync("someone.else");

        var admin = app.CreateTestClient();
        await admin.SignInAsync("root");

        var first = await admin.SendAsync(HttpMethod.Post, "/api/admin/users/brian.arnold/aliases", new { alias = "bca" });
        var second = await admin.SendAsync(HttpMethod.Post, "/api/admin/users/someone.else/aliases", new { alias = "bca" });

        Assert.Equal(HttpStatusCode.OK, first.StatusCode);
        Assert.Equal(HttpStatusCode.Conflict, second.StatusCode);
    }

    [Theory]
    [InlineData("has space")]
    [InlineData("../../etc/passwd")]
    [InlineData("bca*")]
    [InlineData("")]
    public async Task An_alias_is_held_to_the_same_character_set_as_a_login_name(string alias)
    {
        using var app = NewApplication();
        await app.CreateTestClient().SignInAsync("brian.arnold");

        var admin = app.CreateTestClient();
        await admin.SignInAsync("root");

        var response = await admin.SendAsync(
            HttpMethod.Post,
            "/api/admin/users/brian.arnold/aliases",
            new { alias });

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task Removing_an_alias_empties_the_page_it_served()
    {
        using var app = NewApplication();

        var user = app.CreateTestClient();
        await user.SignInAsync("brian.arnold");
        await AddKeyAsync(user);

        var admin = app.CreateTestClient();
        await admin.SignInAsync("root");
        await admin.SendAsync(HttpMethod.Post, "/api/admin/users/brian.arnold/aliases", new { alias = "bca" });

        var removed = await admin.SendAsync(HttpMethod.Delete, "/api/admin/users/brian.arnold/aliases/bca");
        Assert.Equal(HttpStatusCode.NoContent, removed.StatusCode);

        using var anonymous = app.CreateClient();
        Assert.Equal(string.Empty, await anonymous.GetStringAsync("/keys/bca"));
        Assert.StartsWith("ssh-ed25519 ", await anonymous.GetStringAsync("/keys/brian.arnold"));
    }

    [Fact]
    public async Task A_user_sees_their_aliases_but_has_no_way_to_change_them()
    {
        using var app = NewApplication();

        var user = app.CreateTestClient();
        await user.SignInAsync("brian.arnold");

        var admin = app.CreateTestClient();
        await admin.SignInAsync("root");
        await admin.SendAsync(HttpMethod.Post, "/api/admin/users/brian.arnold/aliases", new { alias = "bca" });

        var response = await user.SendAsync(HttpMethod.Get, "/api/auth/me");
        var me = await response.Content.ReadFromJsonAsync<CurrentUserResponse>();

        Assert.NotNull(me);
        var alias = Assert.Single(me.Aliases);
        Assert.Equal("bca", alias.Alias);
        Assert.Equal("https://keys.example.com/keys/bca", alias.PublicKeysUrl);
        Assert.False(me.IsAdministrator);

        // The only routes that touch aliases live under /api/admin, which this session cannot use.
        var attempt = await user.SendAsync(
            HttpMethod.Post,
            "/api/admin/users/brian.arnold/aliases",
            new { alias = "self.service" });

        Assert.Equal(HttpStatusCode.Forbidden, attempt.StatusCode);
    }

    private static TestApplication NewApplication()
    {
        var app = new TestApplication { Administrators = { "root" } };
        app.Directory.Add("root").Add("brian.arnold").Add("someone.else");
        return app;
    }

    private static async Task AddKeyAsync(TestClient client)
    {
        var response = await client.SendAsync(
            HttpMethod.Post,
            "/api/keys",
            new { name = "laptop", publicKey = TestKeys.Ed25519 });

        response.EnsureSuccessStatusCode();
    }
}
