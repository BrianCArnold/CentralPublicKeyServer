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

        if (_entries.TryGetValue(accountName, out var entry))
        {
            // Decided under the entry's lock but reported outside it: writing a log line is slow
            // enough that holding a lock across it would be a poor trade.
            var remembered = TryServeFromMemory(accountName, entry, now);

            if (remembered.Presence is { } presence)
            {
                Report(accountName, presence, remembered);
                return presence;
            }
        }

        // The one path that makes the caller wait. Said before the call as well as after, so
        // that a directory which never answers is visible in the log rather than just a gap.
        logger.LogInformation(
            "Keys for {Account}: nothing usable in memory, waiting for the directory to answer.",
            accountName);

        var startedAt = time.GetTimestamp();
        var answer = await CheckAsync(accountName, cancellationToken);

        logger.LogInformation(
            "Keys for {Account}: directory answered {Presence} after {Elapsed}.",
            accountName,
            answer,
            time.GetElapsedTime(startedAt));

        return answer;
    }

    /// <summary>
    /// The answer to serve without waiting on the directory, and which of the ways it was
    /// arrived at. A null presence means the directory has to be asked before anything is served.
    /// </summary>
    private MemoryAnswer TryServeFromMemory(string accountName, Entry entry, DateTimeOffset now)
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
                return sinceAttempt < RetryAfter
                    ? new MemoryAnswer(DirectoryPresence.Unknown, AnswerSource.HoldingOff, age, sinceAttempt)
                    : new MemoryAnswer(null, AnswerSource.Directory, age, sinceAttempt);
            }

            // Still inside its lifetime, so it is served either way. Past the refresh age it is
            // renewed in the background, which is what keeps a short outage invisible.
            if (age >= RefreshAfter && sinceAttempt >= RetryAfter)
            {
                entry.LastAttemptAt = now;
                StartBackgroundRefresh(accountName, entry);

                return new MemoryAnswer(entry.Presence, AnswerSource.MemoryWithRefresh, age, sinceAttempt);
            }

            return new MemoryAnswer(entry.Presence, AnswerSource.Memory, age, sinceAttempt);
        }
    }

    /// <summary>Says which of the paths an answer came by, so an operator can see the cache working.</summary>
    private void Report(string accountName, DirectoryPresence presence, MemoryAnswer answer)
    {
        switch (answer.Source)
        {
            case AnswerSource.Memory:
                logger.LogInformation(
                    "Keys for {Account}: {Presence} from memory, confirmed {Age} ago.",
                    accountName,
                    presence,
                    answer.Age);
                break;

            case AnswerSource.MemoryWithRefresh:
                logger.LogInformation(
                    "Keys for {Account}: {Presence} from memory, confirmed {Age} ago; refreshing "
                    + "from the directory in the background.",
                    accountName,
                    presence,
                    answer.Age);
                break;

            case AnswerSource.HoldingOff:
                logger.LogInformation(
                    "Keys for {Account}: not confirmed, and the directory was last asked {SinceAttempt} "
                    + "ago; holding off until the retry interval passes rather than asking again.",
                    accountName,
                    answer.SinceAttempt);
                break;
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
                var answer = await CheckAsync(accountName, CancellationToken.None);

                logger.LogInformation(
                    "Keys for {Account}: background refresh finished, directory says {Presence}.",
                    accountName,
                    answer);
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

    /// <summary>Which of the paths an answer came by, for the log line that reports it.</summary>
    private enum AnswerSource
    {
        /// <summary>Straight from memory, still fresh.</summary>
        Memory,

        /// <summary>From memory, with a refresh started behind it.</summary>
        MemoryWithRefresh,

        /// <summary>Not confirmed, and too soon after a failed attempt to ask again.</summary>
        HoldingOff,

        /// <summary>Nothing usable in memory; the directory has to be waited for.</summary>
        Directory,
    }

    private readonly record struct MemoryAnswer(
        DirectoryPresence? Presence,
        AnswerSource Source,
        TimeSpan Age,
        TimeSpan SinceAttempt);

    private sealed class Entry
    {
        /// <summary>Guarded by Interlocked rather than the lock, so it can be cleared from the refresh.</summary>
        public int Refreshing;

        public DirectoryPresence Presence = DirectoryPresence.Unknown;

        public DateTimeOffset RecordedAt;

        public DateTimeOffset LastAttemptAt;
    }
}
