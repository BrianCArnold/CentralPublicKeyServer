using System.Net;
using System.Net.Http.Json;
using CentralPublicKeyServer.Api.Contracts;
using Microsoft.EntityFrameworkCore;
using Xunit;

namespace CentralPublicKeyServer.Tests;

/// <summary>
/// An Active Directory account answers to several names. Signing in under any of them has to
/// reach the one account, and an SSH server fetching keys has to be able to use whichever form
/// its own configuration hands it.
/// </summary>
public class QualifiedNameTests
{
    [Theory]
    [InlineData("brian.arnold")]
    [InlineData("CORP\\brian.arnold")]
    [InlineData("corp\\Brian.Arnold")]
    [InlineData("brian.arnold@CORP")]
    [InlineData("brian.arnold@corp.example.com")]
    public async Task Every_form_of_a_name_signs_in_as_the_one_account(string typed)
    {
        using var app = NewApplication();

        var client = app.CreateTestClient();
        var response = await client.SignInAsync(typed);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        var me = await response.Content.ReadFromJsonAsync<CurrentUserResponse>();

        Assert.NotNull(me);
        Assert.Equal("brian.arnold", me.Username);

        // One account, so one public URL, whatever was typed to get here.
        Assert.Equal("https://keys.example.com/keys/brian.arnold", me.PublicKeysUrl);
    }

    [Fact]
    public async Task Signing_in_twice_under_different_forms_does_not_make_two_accounts()
    {
        using var app = NewApplication();

        await app.CreateTestClient().SignInAsync("brian.arnold");
        await app.CreateTestClient().SignInAsync("CORP\\brian.arnold");
        await app.CreateTestClient().SignInAsync("brian.arnold@corp.example.com");

        await app.WithDbAsync(async db =>
            Assert.Equal(1, await db.Users.CountAsync(u => u.Username == "brian.arnold")));
    }

    [Theory]
    [InlineData("brian.arnold@evil.example")]
    [InlineData("OTHER\\brian.arnold")]
    public async Task A_name_carrying_another_domain_is_not_accepted(string typed)
    {
        using var app = NewApplication();

        var response = await app.CreateTestClient().SignInAsync(typed);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Theory]
    // %5C is the backslash. Written encoded because System.Uri rewrites a raw backslash in a
    // path to a forward slash before the request is ever sent; servers and curl pass it through.
    [InlineData("/keys/brian.arnold")]
    [InlineData("/keys/CORP%5Cbrian.arnold")]
    [InlineData("/keys/corp%5CBrian.Arnold")]
    [InlineData("/keys/brian.arnold@CORP")]
    [InlineData("/keys/brian.arnold@corp.example.com")]
    public async Task The_key_page_answers_to_every_form_of_the_name(string path)
    {
        using var app = NewApplication();

        var user = app.CreateTestClient();
        await user.SignInAsync("brian.arnold");
        await AddKeyAsync(user);

        using var anonymous = app.CreateClient();

        Assert.StartsWith("ssh-ed25519 ", await anonymous.GetStringAsync(path));
    }

    [Fact]
    public async Task An_alias_answers_to_the_qualified_forms_too()
    {
        using var app = NewApplication();

        var user = app.CreateTestClient();
        await user.SignInAsync("brian.arnold");
        await AddKeyAsync(user);

        var admin = app.CreateTestClient();
        await admin.SignInAsync("root");
        await admin.SendAsync(HttpMethod.Post, "/api/admin/users/brian.arnold/aliases", new { alias = "bca" });

        using var anonymous = app.CreateClient();

        Assert.StartsWith("ssh-ed25519 ", await anonymous.GetStringAsync("/keys/CORP%5Cbca"));
        Assert.StartsWith("ssh-ed25519 ", await anonymous.GetStringAsync("/keys/bca@corp.example.com"));
    }

    [Theory]
    [InlineData("/keys/OTHER%5Cbrian.arnold")]
    [InlineData("/keys/brian.arnold@evil.example")]
    public async Task The_key_page_serves_nothing_for_another_domains_name(string path)
    {
        using var app = NewApplication();

        var user = app.CreateTestClient();
        await user.SignInAsync("brian.arnold");
        await AddKeyAsync(user);

        using var anonymous = app.CreateClient();

        // Empty rather than a 404, like every other name this service does not publish.
        Assert.Equal(string.Empty, await anonymous.GetStringAsync(path));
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
