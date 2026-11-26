using CentralPublicKeyServer.Api.Configuration;
using CentralPublicKeyServer.Api.Ldap;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Xunit;

namespace CentralPublicKeyServer.Tests;

/// <summary>
/// The cache exists so that an SSH server fetching a key page does not put a question to the
/// domain controller on every login attempt, and so that the domain controller being briefly
/// unreachable does not stop people logging in. Those two are in tension with noticing that an
/// account has been deleted, and the ages are where that trade is made.
/// </summary>
public class DirectoryAccountCacheTests
{
    [Fact]
    public async Task The_directory_is_asked_the_first_time_a_name_comes_up()
    {
        var (cache, lookup, _) = Build();

        Assert.Equal(DirectoryPresence.Present, await cache.GetAsync("alice", default));
        Assert.Equal(1, lookup.Calls);
    }

    [Fact]
    public async Task A_fresh_answer_is_served_without_asking_again()
    {
        var (cache, lookup, time) = Build();

        await cache.GetAsync("alice", default);
        time.Advance(TimeSpan.FromMinutes(29));

        Assert.Equal(DirectoryPresence.Present, await cache.GetAsync("alice", default));
        Assert.Equal(1, lookup.Calls);
    }

    [Fact]
    public async Task Past_the_refresh_age_the_answer_is_still_served_and_renewed_behind_it()
    {
        var (cache, lookup, time) = Build();

        await cache.GetAsync("alice", default);
        time.Advance(TimeSpan.FromMinutes(31));

        // Answered from memory. The caller is an SSH login in progress and is not made to wait
        // for the directory.
        Assert.Equal(DirectoryPresence.Present, await cache.GetAsync("alice", default));

        await WaitForAsync(() => lookup.Calls == 2);
    }

    [Fact]
    public async Task A_refresh_that_fails_leaves_the_remembered_answer_alone()
    {
        var (cache, lookup, time) = Build();

        await cache.GetAsync("alice", default);
        time.Advance(TimeSpan.FromMinutes(31));
        lookup.Next = DirectoryAccountResult.Unavailable;

        Assert.Equal(DirectoryPresence.Present, await cache.GetAsync("alice", default));
        await WaitForAsync(() => lookup.Calls == 2);

        // This is the point of the refresh window: the directory went away, and because the
        // answer had not yet expired nobody fetching keys noticed.
        time.Advance(TimeSpan.FromMinutes(5));
        Assert.Equal(DirectoryPresence.Present, await cache.GetAsync("alice", default));
    }

    [Fact]
    public async Task Once_expired_with_the_directory_down_the_answer_is_unknown()
    {
        var (cache, lookup, time) = Build();

        await cache.GetAsync("alice", default);
        lookup.Next = DirectoryAccountResult.Unavailable;
        time.Advance(TimeSpan.FromMinutes(61));

        Assert.Equal(DirectoryPresence.Unknown, await cache.GetAsync("alice", default));
    }

    [Fact]
    public async Task Once_expired_the_directory_is_asked_again_before_anything_is_served()
    {
        var (cache, lookup, time) = Build();

        await cache.GetAsync("alice", default);
        time.Advance(TimeSpan.FromMinutes(61));

        Assert.Equal(DirectoryPresence.Present, await cache.GetAsync("alice", default));
        Assert.Equal(2, lookup.Calls);
    }

    [Fact]
    public async Task An_outage_is_not_met_with_one_connection_per_request()
    {
        var (cache, lookup, time) = Build();
        lookup.Next = DirectoryAccountResult.Unavailable;

        Assert.Equal(DirectoryPresence.Unknown, await cache.GetAsync("alice", default));
        Assert.Equal(DirectoryPresence.Unknown, await cache.GetAsync("alice", default));
        Assert.Equal(DirectoryPresence.Unknown, await cache.GetAsync("alice", default));

        // Still one attempt: each of those would otherwise have waited out a connection timeout
        // while an SSH login sat there.
        Assert.Equal(1, lookup.Calls);

        time.Advance(TimeSpan.FromSeconds(61));
        await cache.GetAsync("alice", default);
        Assert.Equal(2, lookup.Calls);
    }

    [Fact]
    public async Task A_name_the_directory_does_not_have_is_remembered_too()
    {
        var (cache, lookup, time) = Build();
        lookup.Next = DirectoryAccountResult.NotFound;

        Assert.Equal(DirectoryPresence.Absent, await cache.GetAsync("ghost", default));

        time.Advance(TimeSpan.FromMinutes(29));

        Assert.Equal(DirectoryPresence.Absent, await cache.GetAsync("ghost", default));
        Assert.Equal(1, lookup.Calls);
    }

    [Fact]
    public async Task A_deletion_is_noticed_when_the_answer_is_refreshed()
    {
        var (cache, lookup, time) = Build();

        await cache.GetAsync("alice", default);

        lookup.Next = DirectoryAccountResult.NotFound;
        time.Advance(TimeSpan.FromMinutes(31));

        // The request that triggers the refresh is still served the old answer; the one after
        // the refresh lands sees the deletion.
        Assert.Equal(DirectoryPresence.Present, await cache.GetAsync("alice", default));
        await WaitForAsync(() => lookup.Calls == 2);

        Assert.Equal(DirectoryPresence.Absent, await cache.GetAsync("alice", default));
    }

    [Fact]
    public async Task Each_name_is_remembered_separately()
    {
        var (cache, lookup, _) = Build();

        Assert.Equal(DirectoryPresence.Present, await cache.GetAsync("alice", default));

        lookup.Next = DirectoryAccountResult.NotFound;

        Assert.Equal(DirectoryPresence.Absent, await cache.GetAsync("bob", default));
        Assert.Equal(DirectoryPresence.Present, await cache.GetAsync("alice", default));
    }

    [Fact]
    public async Task The_ages_are_configurable()
    {
        var (cache, lookup, time) = Build(refreshMinutes: 1, expiryMinutes: 2, retrySeconds: 1);

        await cache.GetAsync("alice", default);

        lookup.Next = DirectoryAccountResult.Unavailable;
        time.Advance(TimeSpan.FromMinutes(3));

        // With the shipped hour this would still be serving the remembered answer.
        Assert.Equal(DirectoryPresence.Unknown, await cache.GetAsync("alice", default));
    }

    private static (DirectoryAccountCache Cache, CountingLookup Lookup, TestTime Time) Build(
        int refreshMinutes = 30,
        int expiryMinutes = 60,
        int retrySeconds = 60)
    {
        var lookup = new CountingLookup();

        var services = new ServiceCollection();
        services.AddSingleton<IDirectoryLookup>(lookup);
        var provider = services.BuildServiceProvider();

        var time = new TestTime();

        var cache = new DirectoryAccountCache(
            provider.GetRequiredService<IServiceScopeFactory>(),
            time,
            Options.Create(new AppOptions
            {
                DirectoryCheckRefreshMinutes = refreshMinutes,
                DirectoryCheckExpiryMinutes = expiryMinutes,
                DirectoryCheckRetrySeconds = retrySeconds,
            }),
            NullLogger<DirectoryAccountCache>.Instance);

        return (cache, lookup, time);
    }

    /// <summary>The background refresh is deliberately not awaited, so tests watch for it.</summary>
    private static async Task WaitForAsync(Func<bool> condition)
    {
        for (var attempt = 0; attempt < 300 && !condition(); attempt++)
        {
            await Task.Delay(10);
        }

        Assert.True(condition(), "The background refresh did not happen.");
    }

    private sealed class CountingLookup : IDirectoryLookup
    {
        private int _calls;

        public DirectoryAccountResult Next { get; set; } = DirectoryAccountResult.Found("alice");

        public int Calls => Volatile.Read(ref _calls);

        public Task<DirectoryAccountResult> FindAccountAsync(
            string accountName,
            CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _calls);
            return Task.FromResult(Next);
        }
    }
}
