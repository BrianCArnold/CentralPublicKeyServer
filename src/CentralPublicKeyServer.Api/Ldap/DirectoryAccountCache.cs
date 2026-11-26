using System.Collections.Concurrent;
using CentralPublicKeyServer.Api.Configuration;
using Microsoft.Extensions.Options;

namespace CentralPublicKeyServer.Api.Ldap;

/// <summary>
/// An answer about an account passes through three ages:
///
/// <list type="bullet">
/// <item><b>Fresh</b> — younger than the refresh age. Served straight from memory.</item>
/// <item><b>Due a refresh</b> — past the refresh age but not yet expired. Still served from
/// memory, with a refresh started in the background. This window is what lets the directory be
/// down for a while without anybody noticing: the answer is renewed well before it runs out.</item>
/// <item><b>Expired</b> — past the expiry age. The directory has to be asked before anything is
/// served, and if it cannot be reached the answer is unknown.</item>
/// </list>
///
/// A failed attempt is remembered too, so that an outage does not turn every incoming request
/// into another doomed LDAP connection. Without that, a domain controller that is down would be
/// asked once per SSH login attempt and each one would wait out the connection timeout.
/// </summary>
public sealed class DirectoryAccountCache(
    IServiceScopeFactory scopeFactory,
    TimeProvider time,
    IOptions<AppOptions> options,
    ILogger<DirectoryAccountCache> logger) : IDirectoryAccountCache
{
    private readonly ConcurrentDictionary<string, Entry> _entries = new(StringComparer.Ordinal);
    private readonly AppOptions _options = options.Value;

    private TimeSpan RefreshAfter => TimeSpan.FromMinutes(_options.DirectoryCheckRefreshMinutes);

    private TimeSpan ExpireAfter => TimeSpan.FromMinutes(_options.DirectoryCheckExpiryMinutes);

    private TimeSpan RetryAfter => TimeSpan.FromSeconds(_options.DirectoryCheckRetrySeconds);

    public async Task<DirectoryPresence> GetAsync(string accountName, CancellationToken cancellationToken)
    {
        var now = time.GetUtcNow();

        if (_entries.TryGetValue(accountName, out var entry)
            && TryServeFromMemory(accountName, entry, now) is { } remembered)
        {
            return remembered;
        }

        return await CheckAsync(accountName, cancellationToken);
    }

    /// <summary>
    /// The answer to serve without waiting on the directory, or null when it has to be asked
    /// before anything can be served.
    /// </summary>
    private DirectoryPresence? TryServeFromMemory(string accountName, Entry entry, DateTimeOffset now)
    {
        lock (entry)
        {
            var sinceAttempt = now - entry.LastAttemptAt;
            var age = now - entry.RecordedAt;

            // Nothing usable was ever established for this name, or what there was has run out.
            // Either way the directory has to answer before keys are served — but not more often
            // than the retry interval, or an outage means one doomed connection per request.
            if (entry.Presence is DirectoryPresence.Unknown || age >= ExpireAfter)
            {
                return sinceAttempt < RetryAfter ? DirectoryPresence.Unknown : null;
            }

            // Still inside its lifetime, so it is served either way. Past the refresh age it is
            // renewed in the background, which is what keeps a short outage invisible.
            if (age >= RefreshAfter && sinceAttempt >= RetryAfter)
            {
                entry.LastAttemptAt = now;
                StartBackgroundRefresh(accountName, entry);
            }

            return entry.Presence;
        }
    }

    /// <summary>
    /// Asks the directory and records whatever came back. A failure is recorded as well as a
    /// success, because knowing when the last attempt was is what paces the retries.
    /// </summary>
    private async Task<DirectoryPresence> CheckAsync(string accountName, CancellationToken cancellationToken)
    {
        var result = await LookUpAsync(accountName, cancellationToken);
        var now = time.GetUtcNow();

        var presence = result.Status switch
        {
            DirectoryLookupStatus.Found => DirectoryPresence.Present,
            DirectoryLookupStatus.NotFound => DirectoryPresence.Absent,
            _ => DirectoryPresence.Unknown,
        };

        if (presence is DirectoryPresence.Unknown)
        {
            logger.LogWarning(
                "Could not confirm with the directory whether {Account} still exists; "
                + "keys for that name will not be served until it answers.",
                accountName);
        }

        var entry = _entries.GetOrAdd(accountName, _ => new Entry());

        lock (entry)
        {
            entry.LastAttemptAt = now;

            // A failed check never overwrites an answer that is still inside its lifetime: the
            // whole point of the refresh window is that a brief outage changes nothing.
            if (presence is not DirectoryPresence.Unknown
                || entry.Presence is DirectoryPresence.Unknown
                || now - entry.RecordedAt >= ExpireAfter)
            {
                entry.Presence = presence;
                entry.RecordedAt = now;
            }

            return entry.Presence;
        }
    }

    private void StartBackgroundRefresh(string accountName, Entry entry)
    {
        if (Interlocked.CompareExchange(ref entry.Refreshing, 1, 0) != 0)
        {
            return;
        }

        // Deliberately not awaited, and deliberately not given the request's cancellation token:
        // the caller has already been answered from memory and the refresh has to outlive them.
        _ = Task.Run(async () =>
        {
            try
            {
                await CheckAsync(accountName, CancellationToken.None);
            }
            catch (Exception ex)
            {
                // Nothing above this to catch it, and a failed refresh is not fatal: the
                // remembered answer stays valid until it expires.
                logger.LogWarning(ex, "Background directory refresh for {Account} failed.", accountName);
            }
            finally
            {
                Interlocked.Exchange(ref entry.Refreshing, 0);
            }
        });
    }

    /// <summary>
    /// The lookup is a scoped service and this cache is a singleton, so the background refresh
    /// needs a scope of its own rather than one borrowed from a request that has already ended.
    /// </summary>
    private async Task<DirectoryAccountResult> LookUpAsync(string accountName, CancellationToken cancellationToken)
    {
        using var scope = scopeFactory.CreateScope();
        var lookup = scope.ServiceProvider.GetRequiredService<IDirectoryLookup>();

        return await lookup.FindAccountAsync(accountName, cancellationToken);
    }

    private sealed class Entry
    {
        /// <summary>Guarded by Interlocked rather than the lock, so it can be cleared from the refresh.</summary>
        public int Refreshing;

        public DirectoryPresence Presence = DirectoryPresence.Unknown;

        public DateTimeOffset RecordedAt;

        public DateTimeOffset LastAttemptAt;
    }
}
