using CentralPublicKeyServer.Api.Data;
using CentralPublicKeyServer.Api.Ssh.Server;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace CentralPublicKeyServer.Tests;

/// <summary>
/// What happens to the authorized_keys file ssh-copy-id pipes over the connection. Arriving
/// this way must not be a way round anything the web page enforces, so the parser, the limit
/// and the duplicate check are all the same ones.
/// </summary>
public class SshKeyInstallerTests
{
    [Fact]
    public async Task A_key_is_installed_and_named_after_its_comment()
    {
        using var app = new TestApplication();
        var userId = await UserAsync(app);

        var report = await InstallAsync(app, userId, TestKeys.Ed25519);

        Assert.Contains("added:", report);
        Assert.Contains("1 key added to alice", report);

        await app.WithDbAsync(async db =>
        {
            var key = await db.SshPublicKeys.SingleAsync();

            Assert.Equal(TestKeys.Ed25519Fingerprint, key.Fingerprint);
            Assert.True(key.IsEnabled);

            // The comment on a .pub file is normally user@host, which is a better label than
            // anything this end could invent.
            Assert.Equal("test@example", key.Name);
        });
    }

    [Fact]
    public async Task Several_keys_at_once_all_arrive()
    {
        using var app = new TestApplication();
        var userId = await UserAsync(app);

        var report = await InstallAsync(app, userId, $"{TestKeys.Ed25519}\n{TestKeys.Rsa2048}\n");

        Assert.Contains("2 keys added to alice", report);
        await app.WithDbAsync(async db => Assert.Equal(2, await db.SshPublicKeys.CountAsync()));
    }

    [Fact]
    public async Task A_key_already_held_is_reported_rather_than_duplicated()
    {
        using var app = new TestApplication();
        var userId = await UserAsync(app);

        await InstallAsync(app, userId, TestKeys.Ed25519);
        var report = await InstallAsync(app, userId, TestKeys.Ed25519);

        Assert.Contains("already present", report);
        Assert.Contains("0 keys added", report);
        await app.WithDbAsync(async db => Assert.Equal(1, await db.SshPublicKeys.CountAsync()));
    }

    [Fact]
    public async Task An_unusable_line_is_skipped_and_the_rest_still_arrive()
    {
        using var app = new TestApplication();
        var userId = await UserAsync(app);

        // A 1024-bit RSA key is below the configured minimum. Refusing the whole file over it
        // would strand anyone whose authorized_keys holds one old key.
        var report = await InstallAsync(app, userId, $"{TestKeys.Rsa1024}\n{TestKeys.Ed25519}\n");

        Assert.Contains("skipped:", report);
        Assert.Contains("1 key added", report);
        await app.WithDbAsync(async db => Assert.Equal(1, await db.SshPublicKeys.CountAsync()));
    }

    [Fact]
    public async Task Comments_and_blank_lines_are_passed_over()
    {
        using var app = new TestApplication();
        var userId = await UserAsync(app);

        var report = await InstallAsync(app, userId, $"# my keys\n\n{TestKeys.Ed25519}\n\n");

        Assert.Contains("1 key added", report);
        Assert.DoesNotContain("skipped:", report);
    }

    [Fact]
    public async Task The_key_limit_is_respected()
    {
        using var app = new TestApplication { MaxKeysPerUser = 1 };
        var userId = await UserAsync(app);

        var report = await InstallAsync(app, userId, $"{TestKeys.Ed25519}\n{TestKeys.Rsa2048}\n");

        Assert.Contains("maximum of 1 keys", report);
        await app.WithDbAsync(async db => Assert.Equal(1, await db.SshPublicKeys.CountAsync()));
    }

    [Fact]
    public async Task Nothing_usable_is_said_plainly()
    {
        using var app = new TestApplication();
        var userId = await UserAsync(app);

        var report = await InstallAsync(app, userId, "not a key at all\n");

        Assert.Contains("skipped:", report);
        Assert.Contains("0 keys added", report);
    }

    private static async Task<string> InstallAsync(TestApplication app, int userId, string text)
    {
        using var scope = app.Services.CreateScope();
        var installer = scope.ServiceProvider.GetRequiredService<SshKeyInstaller>();

        return await installer.InstallAsync(userId, "alice", "a test", text, default);
    }

    private static async Task<int> UserAsync(TestApplication app)
    {
        var id = 0;

        await app.WithDbAsync(async db =>
        {
            var user = new AppUser
            {
                Username = "alice",
                CreatedAtUtc = DateTime.UtcNow,
                LastLoginAtUtc = DateTime.UtcNow,
            };

            db.Users.Add(user);
            await db.SaveChangesAsync();
            id = user.Id;
        });

        return id;
    }
}
