using System.Net;
using CentralPublicKeyServer.Api.Ldap;
using Microsoft.EntityFrameworkCore;
using Xunit;

namespace CentralPublicKeyServer.Tests;

/// <summary>
/// An alias publishes one account's keys under a second name, so the name has to be one nobody
/// else can turn out to own. The local tables are not enough to establish that: this application
/// only has a row for someone once they have signed in, and most of a directory never has.
/// </summary>
public class AliasDirectoryCollisionTests
{
    [Fact]
    public async Task An_alias_cannot_take_the_name_of_a_directory_account_that_has_never_signed_in()
    {
        using var app = NewApplication();

        // carol exists in the directory and nowhere else: no row, no keys, no sign-in. This is
        // what almost every account in a real domain looks like from here.
        app.Directory.Add("carol");

        var admin = await AdminAsync(app);
        var response = await admin.SendAsync(
            HttpMethod.Post,
            "/api/admin/users/brian.arnold/aliases",
            new { alias = "carol" });

        Assert.Equal(HttpStatusCode.Conflict, response.StatusCode);

        await app.WithDbAsync(async db =>
            Assert.False(await db.UserAliases.AnyAsync(a => a.Alias == "carol")));
    }

    [Fact]
    public async Task The_directory_is_asked_whatever_case_the_alias_was_typed_in()
    {
        using var app = NewApplication();
        app.Directory.Add("carol");

        var admin = await AdminAsync(app);
        var response = await admin.SendAsync(
            HttpMethod.Post,
            "/api/admin/users/brian.arnold/aliases",
            new { alias = "CAROL" });

        Assert.Equal(HttpStatusCode.Conflict, response.StatusCode);
    }

    [Fact]
    public async Task A_name_nobody_in_the_directory_holds_is_allowed()
    {
        using var app = NewApplication();

        var admin = await AdminAsync(app);
        var response = await admin.SendAsync(
            HttpMethod.Post,
            "/api/admin/users/brian.arnold/aliases",
            new { alias = "bca" });

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        await app.WithDbAsync(async db =>
            Assert.True(await db.UserAliases.AnyAsync(a => a.Alias == "bca")));
    }

    [Theory]
    [InlineData(DirectoryLookupStatus.Unavailable)]
    [InlineData(DirectoryLookupStatus.NotConfigured)]
    public async Task An_alias_is_refused_when_the_directory_cannot_be_asked(DirectoryLookupStatus status)
    {
        using var app = NewApplication();
        app.Directory.LookupStatusOverride = status;

        var admin = await AdminAsync(app);
        var response = await admin.SendAsync(
            HttpMethod.Post,
            "/api/admin/users/brian.arnold/aliases",
            new { alias = "bca" });

        // Refused rather than allowed through: an unchecked alias is the exact collision the
        // check exists to prevent, and it would not be noticed until its real owner signed in.
        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);

        await app.WithDbAsync(async db =>
            Assert.False(await db.UserAliases.AnyAsync(a => a.Alias == "bca")));
    }

    [Fact]
    public async Task The_local_tables_are_still_checked_before_the_directory()
    {
        using var app = NewApplication();

        // Nothing in the directory would stop this one; the clash is with an account here.
        var admin = await AdminAsync(app);
        var response = await admin.SendAsync(
            HttpMethod.Post,
            "/api/admin/users/brian.arnold/aliases",
            new { alias = "someone.else" });

        Assert.Equal(HttpStatusCode.Conflict, response.StatusCode);
    }

    private static TestApplication NewApplication()
    {
        var app = new TestApplication { Administrators = { "root" } };
        app.Directory.Add("root").Add("brian.arnold").Add("someone.else");
        return app;
    }

    private static async Task<TestClient> AdminAsync(TestApplication app)
    {
        // Both accounts have to exist locally for the alias routes to find them, which only
        // happens once they have signed in.
        await app.CreateTestClient().SignInAsync("brian.arnold");
        await app.CreateTestClient().SignInAsync("someone.else");

        var admin = app.CreateTestClient();
        await admin.SignInAsync("root");
        return admin;
    }
}
