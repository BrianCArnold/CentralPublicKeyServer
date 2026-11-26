using System.Net;
using System.Net.Http.Json;
using CentralPublicKeyServer.Api.Contracts;
using CentralPublicKeyServer.Api.GitHub;
using Xunit;

namespace CentralPublicKeyServer.Tests;

/// <summary>
/// Importing copies the keys an account publishes at github.com/&lt;name&gt;.keys onto the
/// signed-in user's own account. It is a batch, so most of what matters is what happens to the
/// keys that cannot be taken: they are reported, and they do not stop the ones that can.
/// </summary>
public class GitHubImportTests
{
    /// <summary>GitHub publishes keys without the trailing comment, so neither do these.</summary>
    private static string Published(string keyLine) => string.Join(' ', keyLine.Split(' ').Take(2));

    [Fact]
    public async Task Keys_an_account_publishes_are_added_to_the_signed_in_user()
    {
        using var app = NewApplication();
        app.GitHub.Add("BrianCArnold", Published(TestKeys.Ed25519), Published(TestKeys.Rsa2048));

        var user = app.CreateTestClient();
        await user.SignInAsync("brian.arnold");

        var result = await ImportAsync(user, "BrianCArnold");

        Assert.Equal(2, result.Imported);
        Assert.Empty(result.Skipped);
        Assert.Equal("github.com/BrianCArnold", result.Source);

        var fingerprints = result.Keys.Select(k => k.Fingerprint).ToList();
        Assert.Contains(TestKeys.Ed25519Fingerprint, fingerprints);
        Assert.Contains(TestKeys.Rsa2048Fingerprint, fingerprints);

        // Numbered, because there is more than one, and marked with where they came from.
        Assert.Equal(["GitHub BrianCArnold #1", "GitHub BrianCArnold #2"], result.Keys.Select(k => k.Name));
        Assert.All(result.Keys, k => Assert.Equal("github.com/BrianCArnold", k.Comment));
    }

    [Fact]
    public async Task Imported_keys_are_published_at_the_users_key_page()
    {
        using var app = NewApplication();
        app.GitHub.Add("BrianCArnold", Published(TestKeys.Ed25519));

        var user = app.CreateTestClient();
        await user.SignInAsync("brian.arnold");
        await ImportAsync(user, "BrianCArnold");

        using var anonymous = app.CreateClient();
        var served = await anonymous.GetStringAsync("/keys/brian.arnold");

        Assert.StartsWith("ssh-ed25519 ", served);
    }

    [Fact]
    public async Task A_single_key_is_not_numbered()
    {
        using var app = NewApplication();
        app.GitHub.Add("BrianCArnold", Published(TestKeys.Ed25519));

        var user = app.CreateTestClient();
        await user.SignInAsync("brian.arnold");

        var result = await ImportAsync(user, "BrianCArnold");

        Assert.Equal("GitHub BrianCArnold", Assert.Single(result.Keys).Name);
    }

    [Fact]
    public async Task A_key_the_user_already_has_is_skipped_rather_than_duplicated()
    {
        using var app = NewApplication();
        app.GitHub.Add("BrianCArnold", Published(TestKeys.Ed25519), Published(TestKeys.Rsa2048));

        var user = app.CreateTestClient();
        await user.SignInAsync("brian.arnold");

        var added = await user.SendAsync(
            HttpMethod.Post,
            "/api/keys",
            new { name = "laptop", publicKey = TestKeys.Ed25519 });
        Assert.Equal(HttpStatusCode.Created, added.StatusCode);

        var result = await ImportAsync(user, "BrianCArnold");

        Assert.Equal(1, result.Imported);
        Assert.Equal(TestKeys.Rsa2048Fingerprint, Assert.Single(result.Keys).Fingerprint);

        var skipped = Assert.Single(result.Skipped);
        Assert.Equal(TestKeys.Ed25519Fingerprint, skipped.Key);
        Assert.Contains("Already", skipped.Reason, StringComparison.OrdinalIgnoreCase);

        // Two keys on the account, not three: the one that was already there was left alone.
        var keys = await user.SendAsync(HttpMethod.Get, "/api/keys");
        Assert.Equal(2, (await keys.Content.ReadFromJsonAsync<List<KeyResponse>>())!.Count);
    }

    [Fact]
    public async Task The_same_key_published_twice_is_only_taken_once()
    {
        using var app = NewApplication();
        app.GitHub.Add("BrianCArnold", Published(TestKeys.Ed25519), Published(TestKeys.Ed25519));

        var user = app.CreateTestClient();
        await user.SignInAsync("brian.arnold");

        var result = await ImportAsync(user, "BrianCArnold");

        Assert.Equal(1, result.Imported);
        Assert.Single(result.Skipped);
    }

    [Fact]
    public async Task Keys_this_server_will_not_accept_are_skipped_and_the_rest_still_arrive()
    {
        using var app = NewApplication();

        // A 1024-bit RSA key is below MinimumRsaKeySizeBits. GitHub will happily publish one,
        // and refusing the whole import over it would make the feature useless to anyone who
        // has an old key sitting on their GitHub account.
        app.GitHub.Add("BrianCArnold", Published(TestKeys.Rsa1024), Published(TestKeys.Ed25519));

        var user = app.CreateTestClient();
        await user.SignInAsync("brian.arnold");

        var result = await ImportAsync(user, "BrianCArnold");

        Assert.Equal(1, result.Imported);
        Assert.Equal(TestKeys.Ed25519Fingerprint, Assert.Single(result.Keys).Fingerprint);

        var skipped = Assert.Single(result.Skipped);
        Assert.Equal("Key 1", skipped.Key);
        Assert.NotEmpty(skipped.Reason);
    }

    [Fact]
    public async Task The_key_limit_is_respected()
    {
        using var app = NewApplication();
        app.MaxKeysPerUser = 1;
        app.GitHub.Add("BrianCArnold", Published(TestKeys.Ed25519), Published(TestKeys.Rsa2048));

        var user = app.CreateTestClient();
        await user.SignInAsync("brian.arnold");

        var result = await ImportAsync(user, "BrianCArnold");

        Assert.Equal(1, result.Imported);
        Assert.Contains("maximum", Assert.Single(result.Skipped).Reason, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task An_import_only_reaches_the_account_that_asked_for_it()
    {
        using var app = NewApplication();
        app.GitHub.Add("BrianCArnold", Published(TestKeys.Ed25519));

        var importer = app.CreateTestClient();
        await importer.SignInAsync("brian.arnold");

        var other = app.CreateTestClient();
        await other.SignInAsync("someone.else");

        await ImportAsync(importer, "BrianCArnold");

        var otherKeys = await other.SendAsync(HttpMethod.Get, "/api/keys");
        Assert.Empty((await otherKeys.Content.ReadFromJsonAsync<List<KeyResponse>>())!);

        using var anonymous = app.CreateClient();
        Assert.Equal(string.Empty, await anonymous.GetStringAsync("/keys/someone.else"));
    }

    [Fact]
    public async Task Signing_in_is_required()
    {
        using var app = NewApplication();
        app.GitHub.Add("BrianCArnold", Published(TestKeys.Ed25519));

        var anonymous = app.CreateTestClient();
        var response = await anonymous.SendAsync(
            HttpMethod.Post,
            "/api/keys/import/github",
            new { username = "BrianCArnold" });

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Theory]
    [InlineData("has spaces")]
    [InlineData("-leadinghyphen")]
    [InlineData("trailinghyphen-")]
    [InlineData("double--hyphen")]
    [InlineData("has/slash")]
    [InlineData("has.dot")]
    [InlineData("../../etc/passwd")]
    [InlineData("evil.example.com/path")]
    [InlineData("")]
    public async Task A_name_github_could_not_have_issued_is_refused(string username)
    {
        using var app = NewApplication();

        var user = app.CreateTestClient();
        await user.SignInAsync("brian.arnold");

        var response = await user.SendAsync(
            HttpMethod.Post,
            "/api/keys/import/github",
            new { username });

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task An_unknown_github_account_is_reported_as_such()
    {
        using var app = NewApplication();

        var user = app.CreateTestClient();
        await user.SignInAsync("brian.arnold");

        var response = await user.SendAsync(
            HttpMethod.Post,
            "/api/keys/import/github",
            new { username = "nobody" });

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
    }

    [Fact]
    public async Task An_account_with_no_published_keys_says_so()
    {
        using var app = NewApplication();
        app.GitHub.Add("BrianCArnold");

        var user = app.CreateTestClient();
        await user.SignInAsync("brian.arnold");

        var response = await user.SendAsync(
            HttpMethod.Post,
            "/api/keys/import/github",
            new { username = "BrianCArnold" });

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task Github_being_unreachable_is_not_reported_as_the_users_mistake()
    {
        using var app = NewApplication();
        app.GitHub.StatusOverride = GitHubKeyFetchStatus.Unavailable;

        var user = app.CreateTestClient();
        await user.SignInAsync("brian.arnold");

        var response = await user.SendAsync(
            HttpMethod.Post,
            "/api/keys/import/github",
            new { username = "BrianCArnold" });

        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
    }

    [Fact]
    public async Task Imports_are_rate_limited()
    {
        using var app = NewApplication();
        app.ImportsPerMinute = 1;
        app.GitHub.Add("BrianCArnold", Published(TestKeys.Ed25519));

        var user = app.CreateTestClient();
        await user.SignInAsync("brian.arnold");

        await ImportAsync(user, "BrianCArnold");

        var second = await user.SendAsync(
            HttpMethod.Post,
            "/api/keys/import/github",
            new { username = "BrianCArnold" });

        Assert.Equal(HttpStatusCode.TooManyRequests, second.StatusCode);
    }

    [Fact]
    public async Task The_import_can_be_turned_off()
    {
        using var app = NewApplication();
        app.AllowGitHubImport = false;
        app.GitHub.Add("BrianCArnold", Published(TestKeys.Ed25519));

        var user = app.CreateTestClient();
        await user.SignInAsync("brian.arnold");

        var response = await user.SendAsync(
            HttpMethod.Post,
            "/api/keys/import/github",
            new { username = "BrianCArnold" });

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);

        // The point of turning it off is that this server stops fetching other people's pages,
        // so the refusal has to come before the lookup and not after it.
        Assert.Equal(0, app.GitHub.FetchCount);

        var keys = await user.SendAsync(HttpMethod.Get, "/api/keys");
        Assert.Empty((await keys.Content.ReadFromJsonAsync<List<KeyResponse>>())!);
    }

    [Fact]
    public async Task Turning_it_off_takes_the_offer_off_the_key_page_too()
    {
        using var app = NewApplication();
        app.AllowGitHubImport = false;

        var user = app.CreateTestClient();
        var response = await user.SignInAsync("brian.arnold");
        var me = await response.Content.ReadFromJsonAsync<CurrentUserResponse>();

        Assert.NotNull(me);
        Assert.False(me.CanImportFromGitHub);
    }

    [Fact]
    public async Task The_offer_is_there_when_the_import_is_on()
    {
        using var app = NewApplication();

        var user = app.CreateTestClient();
        var response = await user.SignInAsync("brian.arnold");
        var me = await response.Content.ReadFromJsonAsync<CurrentUserResponse>();

        Assert.NotNull(me);
        Assert.True(me.CanImportFromGitHub);
    }

    private static async Task<ImportKeysResponse> ImportAsync(TestClient client, string githubUsername)
    {
        var response = await client.SendAsync(
            HttpMethod.Post,
            "/api/keys/import/github",
            new { username = githubUsername });

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        var result = await response.Content.ReadFromJsonAsync<ImportKeysResponse>();
        Assert.NotNull(result);
        return result;
    }

    private static TestApplication NewApplication()
    {
        var app = new TestApplication();
        app.Directory.Add("brian.arnold").Add("someone.else");
        return app;
    }
}
