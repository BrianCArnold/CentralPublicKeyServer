namespace CentralPublicKeyServer.Api.Ldap;

/// <summary>What the directory last said about an account.</summary>
public enum DirectoryPresence
{
    /// <summary>The directory holds an account under that name.</summary>
    Present,

    /// <summary>The directory answered and has no such account.</summary>
    Absent,

    /// <summary>
    /// The directory could not be asked and nothing usable was remembered, so whether the
    /// account exists is simply not known.
    /// </summary>
    Unknown,
}

/// <summary>
/// Remembers, in memory, whether an account still exists in the directory.
///
/// The public key endpoint is fetched by SSH servers on every login attempt, so asking the
/// domain controller each time would both hammer it and make every SSH login depend on it being
/// up. Instead an answer is kept for a while, refreshed in the background before it runs out,
/// and only treated as unknown once it is genuinely stale.
///
/// In memory and not in the database on purpose: this is a cache of somebody else's state, and a
/// restart should go and ask again rather than carry a stale answer across.
/// </summary>
public interface IDirectoryAccountCache
{
    Task<DirectoryPresence> GetAsync(string accountName, CancellationToken cancellationToken);
}
