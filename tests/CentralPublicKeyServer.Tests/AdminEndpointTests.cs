using System.Net;
using System.Net.Http.Json;
using CentralPublicKeyServer.Api.Contracts;
using CentralPublicKeyServer.Api.Data;
using Microsoft.EntityFrameworkCore;
using Xunit;

namespace CentralPublicKeyServer.Tests;

/// <summary>
/// The administrative API hands one user power over another's keys, so what is being checked
/// here is mostly what it refuses: an anonymous caller, an ordinary signed-in user, and an
/// administrator reaching for something administrators are not meant to have.
/// </summary>
public class AdminEndpointTests
{
    /// <summary>Every route on the administrative API, with a body where the verb needs one.</summary>
    public static TheoryData<string, string, object?> AdminRoutes() => new()
    {
        { "GET", "/api/admin/users", null },
        { "GET", "/api/admin/users/victim", null },
        { "PATCH", "/api/admin/users/victim", new { isDisabled = true } },
        { "DELETE", "/api/admin/users/victim/keys/1", null },
        { "POST", "/api/admin/users/victim/aliases", new { alias = "v" } },
        { "DELETE", "/api/admin/users/victim/aliases/v", null },
    };

    [Theory]
    [MemberData(nameof(AdminRoutes))]
    public async Task Refuses_an_anonymous_caller(string method, string path, object? body)
    {
        using var app = NewApplication();
        var client = app.CreateTestClient();

        var response = await client.SendAsync(new HttpMethod(method), path, body);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Theory]
    [MemberData(nameof(AdminRoutes))]
    public async Task Refuses_an_ordinary_signed_in_user(string method, string path, object? body)
    {
        using var app = NewApplication();
        var client = app.CreateTestClient();
        await client.SignInAsync("victim");

        var response = await client.SendAsync(new HttpMethod(method), path, body);

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
    }

    [Theory]
    [MemberData(nameof(AdminRoutes))]
    public async Task Allows_an_administrator(string method, string path, object? body)
    {
        using var app = NewApplication();
        var client = app.CreateTestClient();
        await client.SignInAsync("victim");
        await SeedKeyAsync(app, "victim");

        var admin = app.CreateTestClient();
        await admin.SignInAsync("root");

        var response = await admin.SendAsync(new HttpMethod(method), path, body);

        // 404 on the alias and key routes only means the row is not there; it is still proof
        // the request got past authorization, which is what these cases are about.
        Assert.True(
            response.IsSuccessStatusCode || response.StatusCode == HttpStatusCode.NotFound,
            $"{method} {path} answered {(int)response.StatusCode}.");
    }

    [Fact]
    public async Task A_user_without_the_role_cannot_reach_another_users_keys_through_their_own_endpoints()
    {
        using var app = NewApplication();

        var victim = app.CreateTestClient();
        await victim.SignInAsync("victim");
        var keyId = await SeedKeyAsync(app, "victim");

        var attacker = app.CreateTestClient();
        await attacker.SignInAsync("mallory");

        var deleted = await attacker.SendAsync(HttpMethod.Delete, $"/api/keys/{keyId}");
        var patched = await attacker.SendAsync(HttpMethod.Patch, $"/api/keys/{keyId}", new { isEnabled = false });

        Assert.Equal(HttpStatusCode.NotFound, deleted.StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, patched.StatusCode);

        await app.WithDbAsync(async db =>
            Assert.True(await db.SshPublicKeys.AnyAsync(k => k.Id == keyId)));
    }

    [Fact]
    public async Task An_administrator_can_delete_another_users_key()
    {
        using var app = NewApplication();

        var victim = app.CreateTestClient();
        await victim.SignInAsync("victim");
        var keyId = await SeedKeyAsync(app, "victim");

        var admin = app.CreateTestClient();
        await admin.SignInAsync("root");

        var response = await admin.SendAsync(HttpMethod.Delete, $"/api/admin/users/victim/keys/{keyId}");

        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        await app.WithDbAsync(async db =>
            Assert.False(await db.SshPublicKeys.AnyAsync(k => k.Id == keyId)));
    }

    [Fact]
    public async Task An_administrator_cannot_add_a_key_to_another_account()
    {
        using var app = NewApplication();

        var victim = app.CreateTestClient();
        await victim.SignInAsync("victim");

        var admin = app.CreateTestClient();
        await admin.SignInAsync("root");

        // There is deliberately no route for this: a key nobody's owner put there is a
        // credential that cannot be accounted for.
        var response = await admin.SendAsync(
            HttpMethod.Post,
            "/api/admin/users/victim/keys",
            new { name = "planted", publicKey = TestKeys.Ed25519 });

        Assert.True(
            response.StatusCode is HttpStatusCode.NotFound or HttpStatusCode.MethodNotAllowed,
            $"Adding a key to another account answered {(int)response.StatusCode}; no such route should exist.");

        await app.WithDbAsync(async db =>
            Assert.Empty(await db.SshPublicKeys.ToListAsync()));
    }

    [Fact]
    public async Task An_administrator_cannot_disable_their_own_account()
    {
        using var app = NewApplication();

        var admin = app.CreateTestClient();
        await admin.SignInAsync("root");

        var response = await admin.SendAsync(HttpMethod.Patch, "/api/admin/users/root", new { isDisabled = true });

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        await app.WithDbAsync(async db =>
            Assert.False(await db.Users.AnyAsync(u => u.Username == "root" && u.IsDisabled)));
    }

    [Fact]
    public async Task Membership_of_the_directory_admin_group_is_enough_to_administer()
    {
        using var app = new TestApplication();
        app.Directory.Add("victim").Add("groupadmin", isDirectoryAdministrator: true);

        var client = app.CreateTestClient();
        await client.SignInAsync("groupadmin");

        var response = await client.SendAsync(HttpMethod.Get, "/api/admin/users");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task A_disabled_account_cannot_sign_in_or_keep_using_an_open_session()
    {
        using var app = NewApplication();

        var victim = app.CreateTestClient();
        await victim.SignInAsync("victim");

        var admin = app.CreateTestClient();
        await admin.SignInAsync("root");
        var disabled = await admin.SendAsync(HttpMethod.Patch, "/api/admin/users/victim", new { isDisabled = true });
        Assert.Equal(HttpStatusCode.OK, disabled.StatusCode);

        // The session cookie was issued before the account was disabled, so the open session is
        // the case that would otherwise go on working for hours.
        var withOpenSession = await victim.SendAsync(HttpMethod.Get, "/api/keys");
        Assert.Equal(HttpStatusCode.Forbidden, withOpenSession.StatusCode);

        var freshSignIn = await app.CreateTestClient().SignInAsync("victim");
        Assert.Equal(HttpStatusCode.Forbidden, freshSignIn.StatusCode);
    }

    [Fact]
    public async Task An_administrator_can_re_enable_an_account_and_its_keys_come_back()
    {
        using var app = NewApplication();

        var victim = app.CreateTestClient();
        await victim.SignInAsync("victim");
        await SeedKeyAsync(app, "victim");

        var admin = app.CreateTestClient();
        await admin.SignInAsync("root");

        await admin.SendAsync(HttpMethod.Patch, "/api/admin/users/victim", new { isDisabled = true });
        Assert.Equal(string.Empty, await ReadPublicKeysAsync(app, "victim"));

        await admin.SendAsync(HttpMethod.Patch, "/api/admin/users/victim", new { isDisabled = false });
        Assert.StartsWith("ssh-ed25519 ", await ReadPublicKeysAsync(app, "victim"));
    }

    [Fact]
    public async Task A_disabled_account_looks_exactly_like_a_name_nobody_registered()
    {
        using var app = NewApplication();

        var victim = app.CreateTestClient();
        await victim.SignInAsync("victim");
        await SeedKeyAsync(app, "victim");

        var admin = app.CreateTestClient();
        await admin.SignInAsync("root");
        await admin.SendAsync(HttpMethod.Post, "/api/admin/users/victim/aliases", new { alias = "vic" });
        await admin.SendAsync(HttpMethod.Patch, "/api/admin/users/victim", new { isDisabled = true });

        using var anonymous = app.CreateClient();

        foreach (var name in new[] { "victim", "vic", "nobody-has-this-name" })
        {
            var response = await anonymous.GetAsync($"/keys/{name}");

            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            Assert.Equal(string.Empty, await response.Content.ReadAsStringAsync());
        }
    }

    private static TestApplication NewApplication()
    {
        var app = new TestApplication { Administrators = { "root" } };
        app.Directory.Add("root").Add("victim").Add("mallory");
        return app;
    }

    /// <summary>Adds a key the way a user would, through their own endpoint.</summary>
    private static async Task<int> SeedKeyAsync(TestApplication app, string username)
    {
        var client = app.CreateTestClient();
        await client.SignInAsync(username);

        var response = await client.SendAsync(
            HttpMethod.Post,
            "/api/keys",
            new { name = "laptop", publicKey = TestKeys.Ed25519 });

        response.EnsureSuccessStatusCode();
        var key = await response.Content.ReadFromJsonAsync<KeyResponse>();
        return key!.Id;
    }

    private static async Task<string> ReadPublicKeysAsync(TestApplication app, string name)
    {
        using var anonymous = app.CreateClient();
        return await anonymous.GetStringAsync($"/keys/{name}");
    }
}
